// Package specs 为 11 个 Ginkgo/v2 + Gomega + Testcontainers 集成测试。
package specs

import (
	"context"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"appcenter/tests/testutil"
)

var env *testutil.Env

func TestSpecs(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "AppCenter 集成测试套件")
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
