package privileged

import (
	"testing"

	"github.com/google/uuid"
)

func TestHoldReviewDisclosurePurposeIsDistinct(t *testing.T) {
	t.Parallel()
	hold := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	if ActionLegalHoldsReviewsRead == ActionLegalHoldsRead || ActionLegalHoldsReviewsRead == ActionLegalHoldsReview || ActionLegalHoldsReviewsRead == ActionLegalTranspDownload {
		t.Fatal("hold review history must not reuse a list, mutation, or download purpose")
	}
	if !(ActionScope{Purpose: ActionLegalHoldsReviewsRead, Target: hold}).valid() {
		t.Fatal("hold review history purpose was rejected")
	}
	if (ActionScope{Purpose: ActionLegalHoldsReviewsRead, Target: uuid.Nil}).valid() {
		t.Fatal("nil disclosure target was accepted")
	}
}
