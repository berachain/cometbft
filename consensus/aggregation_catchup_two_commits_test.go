//go:build bls12381

package consensus

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	dbm "github.com/cometbft/cometbft-db"

	abci "github.com/cometbft/cometbft/abci/types"
	cstypes "github.com/cometbft/cometbft/consensus/types"
	"github.com/cometbft/cometbft/crypto/bls12381"
	"github.com/cometbft/cometbft/libs/log"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/types"
	cmttime "github.com/cometbft/cometbft/types/time"
)

// A lagging node can receive valid aggregated commits for the same height
// from peers that committed in different rounds. Only the first is kept, and
// the node still finalizes the height once the block parts arrive.
func TestAddCommitKeepsFirstCommitForHeight(t *testing.T) {
	const N = 4
	genDoc, privVals := blsGenesisDoc(N, 10, blsConsensusParams())

	prodCss, cleanup := blsConsensusNetFromGenesis(t, genDoc, privVals, "consensus_two_commits_prod")
	defer cleanup()
	reactors, blocksSubs, eventBuses := startConsensusNet(t, prodCss, N)
	for j := 0; j < N; j++ {
		go func(j int) {
			for range blocksSubs[j].Out() {
			}
		}(j)
	}
	require.Eventually(t, func() bool { return prodCss[0].blockStore.Height() >= 3 },
		60*time.Second, 50*time.Millisecond, "producer network did not reach height 3")

	const h = int64(1)
	pbs := prodCss[0].blockStore
	block := pbs.LoadBlock(h)
	blockParts, err := block.MakePartSet(types.BlockPartSizeBytes)
	require.NoError(t, err)
	commitA := pbs.LoadBlockCommit(h)
	require.True(t, commitA.HasAggregatedSignature())
	stopConsensusNet(log.TestingLogger(), reactors, eventBuses)

	prodState := prodCss[0].GetState()
	chainID := prodState.ChainID
	valSet := prodState.Validators.Copy()

	// A second valid aggregated commit for the same block, one round later.
	roundB := commitA.Round + 1
	vs := types.NewVoteSet(chainID, h, roundB, cmtproto.PrecommitType, valSet)
	for _, pv := range privVals {
		pk, err := pv.GetPubKey()
		require.NoError(t, err)
		idx, _ := valSet.GetByAddress(pk.Address())
		require.GreaterOrEqual(t, idx, int32(0))
		v, err := types.MakeVote(pv, chainID, idx, h, roundB, cmtproto.PrecommitType, commitA.BlockID, cmttime.Now())
		require.NoError(t, err)
		v.Extension, v.ExtensionSignature = nil, nil
		added, err := vs.AddVote(v)
		require.NoError(t, err)
		require.True(t, added)
	}
	commitB := vs.MakeBLSCommit().ToCommit()
	require.NoError(t, valSet.VerifyCommit(chainID, commitB.BlockID, h, commitB))

	// Late joiner at height 1.
	lateDB := dbm.NewMemDB()
	lateState, err := sm.NewStore(lateDB, sm.StoreOptions{DiscardABCIResponses: false}).LoadFromDBOrGenesisDoc(genDoc)
	require.NoError(t, err)
	lateConfig := ResetConfig("consensus_two_commits_late")
	t.Cleanup(func() { _ = os.RemoveAll(lateConfig.RootDir) })
	ensureDir(filepath.Dir(lateConfig.Consensus.WalFile()), 0o700)
	app := newKVStore()
	_, err = app.InitChain(context.Background(), &abci.RequestInitChain{Validators: types.TM2PB.ValidatorUpdates(lateState.Validators)})
	require.NoError(t, err)
	nonValKey, err := bls12381.GenPrivKey()
	require.NoError(t, err)
	late := newStateWithConfigAndBlockStore(lateConfig, lateState, types.NewMockPVWithParams(nonValKey, false, false), app, lateDB)
	late.SetTimeoutTicker(newMockTickerFunc(true)())
	late.SetLogger(log.TestingLogger().With("module", "consensus", "node", "late"))
	require.NoError(t, late.Start())
	defer func() { _ = late.Stop() }()
	require.Eventually(t, func() bool {
		late.mtx.RLock()
		defer late.mtx.RUnlock()
		return late.Height == h
	}, 5*time.Second, 20*time.Millisecond)

	// Higher-round commit first, then the lower-round one.
	late.peerMsgQueue <- msgInfo{&CommitMessage{commitB}, "peer-roundB", cmttime.Now()}
	require.Eventually(t, func() bool {
		late.mtx.RLock()
		defer late.mtx.RUnlock()
		return late.Votes.GetCommit(roundB) != nil && late.Step >= cstypes.RoundStepCommit
	}, 5*time.Second, 20*time.Millisecond, "first commit not adopted")

	late.peerMsgQueue <- msgInfo{&CommitMessage{commitA}, "peer-roundA", cmttime.Now()}
	require.Never(t, func() bool {
		late.mtx.RLock()
		defer late.mtx.RUnlock()
		return late.Votes.GetCommit(roundB) == nil
	}, 300*time.Millisecond, 20*time.Millisecond, "second commit replaced the first")

	for i := 0; i < int(blockParts.Total()); i++ {
		late.peerMsgQueue <- msgInfo{&BlockPartMessage{Height: h, Round: roundB, Part: blockParts.GetPart(i)}, "peer-roundB", cmttime.Now()}
	}
	require.Eventually(t, func() bool {
		late.mtx.RLock()
		defer late.mtx.RUnlock()
		return late.Height == h+1
	}, 8*time.Second, 50*time.Millisecond, "late node did not finalize height %d", h)
}
