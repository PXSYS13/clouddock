package providertest

import (
	"testing"

	"github.com/PXSYS13/clouddock/internal/domain"
)

func TestMemoryProviderContract(t *testing.T) {
	t.Parallel()
	RunContractSuite(t, NewMemoryProvider("mem-1", domain.ProviderLocal))
}
