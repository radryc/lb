package drains

import (
	"testing"
	"time"

	"github.com/rydzu/ainfra/lb/pkg/model"
)

func TestExpired(t *testing.T) {
	past := time.Now().Add(-time.Minute)
	future := time.Now().Add(time.Hour)
	records := []model.DrainRecord{
		{ID: "a", ExpiresAt: &past},
		{ID: "b", ExpiresAt: &future},
		{ID: "c"},
	}
	got := Expired(records, time.Now())
	if len(got) != 1 || got[0].ID != "a" {
		t.Fatalf("Expired = %+v", got)
	}
}
