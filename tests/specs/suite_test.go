// Package specs contains 11 Ginkgo/v2 + Gomega + Testcontainers integration tests.
package specs

import (
	"context"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"authz/tests/testutil"
)

var env *testutil.Env

func TestSpecs(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "authz integration test suite")
}

var _ = BeforeSuite(func() {
	var err error
	env, err = testutil.Shared(context.Background())
	Expect(err).NotTo(HaveOccurred())
})

var _ = AfterSuite(func() {
	env.Terminate(context.Background())
})

var _ = BeforeEach(func() {
	Expect(env.Reset(context.Background())).To(Succeed())
})
