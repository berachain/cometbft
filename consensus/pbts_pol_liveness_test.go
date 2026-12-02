package consensus

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cometbft/cometbft/abci/example/kvstore"
	"github.com/cometbft/cometbft/internal/test"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
	cmttime "github.com/cometbft/cometbft/types/time"
)

// Liveness counterpart of TestPBTSPOLRoundWithoutPolkaPrevotedNil: a real
// re-proposal must still be prevoted by an unlocked node that holds the polka.
//
// Round 0: the observed node proposes B and prevotes it, one peer prevotes B and
// one prevotes nil, so the node times out and precommits nil (not locked). The
// last peer's prevote for B then arrives late and completes a polka for B in
// round 0. Round 1: the next proposer re-proposes B with POLRound 0 and B's
// original timestamp. The node must prevote B.
func TestPBTSPOLRoundWithPolkaPrevotedByUnlockedNode(t *testing.T) {
	const numValidators = 4

	c := test.ConsensusParams()
	app := kvstore.NewInMemoryApplication()
	genesisTime := cmttime.Now().Add(-10 * time.Second)
	cs, vss := randStateWithAppImplGenesisTime(numValidators, app, c, genesisTime)

	myPubKey, err := vss[0].GetPubKey()
	require.NoError(t, err)
	myAddress := myPubKey.Address()

	proposalCh := subscribe(cs.eventBus, types.EventQueryCompleteProposal)
	newRoundCh := subscribe(cs.eventBus, types.EventQueryNewRound)
	timeoutWaitCh := subscribe(cs.eventBus, types.EventQueryTimeoutWait)
	voteCh := subscribe(cs.eventBus, types.EventQueryVote)

	height, round := cs.Height, cs.Round
	chainID := cs.state.ChainID

	startTestRound(cs, height, round)
	ensureNewRound(newRoundCh, height, round)
	blockID := ensureNewProposal(proposalCh, height, round)
	ensurePrevote(voteCh, height, round)

	signAddVotes(cs, cmtproto.PrevoteType, blockID.Hash, blockID.PartSetHeader, false, vss[1])
	ensurePrevote(voteCh, height, round)
	signAddVotes(cs, cmtproto.PrevoteType, nil, types.PartSetHeader{}, false, vss[2])
	ensurePrevote(voteCh, height, round)

	ensureNewTimeout(timeoutWaitCh, height, round, cs.config.Prevote(round).Nanoseconds())
	ensurePrecommit(voteCh, height, round)

	// Late prevote completes the polka for B in round 0.
	signAddVotes(cs, cmtproto.PrevoteType, blockID.Hash, blockID.PartSetHeader, false, vss[3])
	ensurePrevote(voteCh, height, round)

	rs := cs.GetRoundState()
	require.Nil(t, rs.LockedBlock, "node must not be locked for this test")
	require.Equal(t, int32(0), rs.ValidRound, "late polka should set ValidRound 0")
	validBlock, validParts := rs.ValidBlock, rs.ValidBlockParts
	require.True(t, validBlock.HashesTo(blockID.Hash))

	for _, vs := range vss[1:] {
		signAddVotes(cs, cmtproto.PrecommitType, nil, types.PartSetHeader{}, true, vs)
		ensurePrecommit(voteCh, height, round)
	}

	round++
	incrementRound(vss[1:]...)
	ensureNewRound(newRoundCh, height, round)

	proposal := types.NewProposal(height, round, 0, blockID, validBlock.Time)
	signProposal(t, proposal, chainID, vss[1])
	require.NoError(t, cs.SetProposalAndBlock(proposal, validBlock, validParts, "peer"))

	ensureProposal(proposalCh, height, round, blockID)
	ensurePrevote(voteCh, height, round)

	gotVote := cs.Votes.Prevotes(round).GetByAddress(myAddress)
	require.NotNil(t, gotVote, "observed validator did not prevote at round %d", round)
	require.Equal(t, blockID.Hash, gotVote.BlockID.Hash,
		"a re-proposal backed by a polka in POLRound must be prevoted")
}
