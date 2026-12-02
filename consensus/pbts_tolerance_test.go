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

// The block_time_tolerance wall-clock bound is enforced in the prevote step
// for every proposal. Each rejected case passes the PBTS timeliness check and
// the POLRound polka check, so only the tolerance check can prevote it nil:
// the fresh proposal is timely under a precision wider than the tolerance,
// and the re-proposal carries a real +2/3 polka from round 0, which skips the
// timeliness check. A timely fresh proposal is the control.
func TestStatePrevoteBlockTimeTolerance(t *testing.T) {
	const tol = 5 * time.Second
	cases := map[string]struct {
		polRound int32
		offset   time.Duration
		accept   bool
	}{
		"timely fresh proposal":                      {polRound: -1, offset: 0, accept: true},
		"fresh proposal timely but beyond tolerance": {polRound: -1, offset: tol + time.Second, accept: false},
		"re-proposal with polka beyond tolerance":    {polRound: 0, offset: tol + time.Second, accept: false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := test.ConsensusParams()
			// Precision wider than the tolerance: a fresh proposal tol+1s ahead is
			// timely, so only the tolerance check can reject it.
			c.Synchrony.Precision = 2 * tol
			cs1, vss := randStateWithAppImplGenesisTime(4, kvstore.NewInMemoryApplication(), c, cmttime.Now().Add(-10*time.Second))
			cs1.config.BlockTimeTolerance = tol
			vs2, vs3, vs4 := vss[1], vss[2], vss[3]
			height, round := cs1.Height, cs1.Round+1
			proposalCh := subscribe(cs1.eventBus, types.EventQueryCompleteProposal)
			pv1, err := cs1.privValidator.GetPubKey()
			require.NoError(t, err)
			voteCh := subscribeToVoter(cs1, pv1.Address())

			var blockTime time.Time
			if tc.offset > 0 {
				blockTime = cmttime.Now().Add(tc.offset)
			}
			block, parts, blockID := createProposalBlockWithTime(t, cs1, blockTime)
			if tc.polRound >= 0 {
				// +2/3 prevoted this block in round 0: the re-proposal passes the
				// POLRound check and skips the timeliness check.
				signAddVotes(cs1, cmtproto.PrevoteType, blockID.Hash, blockID.PartSetHeader, false, vs2, vs3, vs4)
			}
			incrementRound(vss[1:]...)
			proposal := types.NewProposal(vs2.Height, round, tc.polRound, blockID, block.Time)
			signProposal(t, proposal, cs1.state.ChainID, vs2)
			require.NoError(t, cs1.SetProposalAndBlock(proposal, block, parts, "some peer"))

			startTestRound(cs1, height, round)
			ensureProposal(proposalCh, height, round, blockID)
			ensurePrevote(voteCh, height, round)
			if tc.accept {
				validatePrevote(t, cs1, round, vss[0], blockID.Hash)
			} else {
				validatePrevote(t, cs1, round, vss[0], nil)
			}
		})
	}
}
