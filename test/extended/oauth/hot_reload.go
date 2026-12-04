package oauth

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	g "github.com/onsi/ginkgo/v2"
	o "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	admissionapi "k8s.io/pod-security-admission/api"

	osinv1 "github.com/openshift/api/osin/v1"

	exutil "github.com/openshift/origin/test/extended/util"
	utiloauth "github.com/openshift/origin/test/extended/util/oauthserver"
	promhelpers "github.com/openshift/origin/test/extended/util/prometheus"
)

// The hot reload only exists in the operand image of the spike branch
// spike/hot-reloading-config of openshift/oauth-server. A stock cluster
// image reads its configuration once at startup, so every test below
// would fail there. Run only when the operand under test is known to
// reload, selected by this environment variable.
const hotReloadEnabledEnv = "OPENSHIFT_ENABLE_OAUTH_HOT_RELOAD_TESTS"

// The standalone OAuth server Pod and its route, from the fixtures in
// test/extended/testdata/oauthserver. The Pod mounts oauth.conf from the
// ConfigMap oauth-config in the test namespace, so editing that ConfigMap
// is the reload trigger: the kubelet swaps the mount symlink and the
// operand watches the file.
const (
	hotReloadPodName  = "test-oauth-server"
	hotReloadRoute    = utiloauth.RouteName
	hotReloadTimeout  = 3 * time.Minute
	hotReloadInterval = time.Second
)

var _ = g.Describe("[sig-auth][Feature:OAuthHotReload] OAuth server configuration hot reload", func() {
	var oc = exutil.NewCLIWithPodSecurityLevel("oauth-hot-reload", admissionapi.LevelBaseline)

	g.BeforeEach(func() {
		if os.Getenv(hotReloadEnabledEnv) == "" {
			g.Skip(fmt.Sprintf("set %s to run the hot reload tests, they require an operand image that reloads the oauthConfig section", hotReloadEnabledEnv))
		}

		// The operand reports reload outcomes as events in the Pod
		// namespace, written through its own service account.
		err := oc.AsAdmin().Run("create").Args("role", "e2e-oauth-events", "--verb=create,patch", "--resource=events").Execute()
		o.Expect(err).ToNot(o.HaveOccurred())
		err = oc.AsAdmin().Run("create").Args("rolebinding", "e2e-oauth-events", "--role", "e2e-oauth-events", "--serviceaccount", fmt.Sprintf("%s:e2e-oauth", oc.Namespace())).Execute()
		o.Expect(err).ToNot(o.HaveOccurred())
	})

	g.Context("with the standalone OAuth server", func() {
		var newTokenReqOpts utiloauth.NewRequestTokenOptionsFunc
		var cleanup func()
		var initialUID types.UID
		var initialRestarts int32

		g.BeforeEach(func() {
			var err error
			newTokenReqOpts, cleanup, err = deployOAuthServer(oc)
			o.Expect(err).ToNot(o.HaveOccurred())

			initialUID, initialRestarts = hotReloadPodState(oc)
		})

		g.AfterEach(func() {
			cleanup()
		})

		g.It("applies an oauthConfig-only change without restarting the Pod [apigroup:oauth.openshift.io]", func() {
			g.By("recording the initial token max age")
			token := hotReloadRequestToken(newTokenReqOpts)
			o.Expect(hotReloadTokenExpiresIn(oc, token)).To(o.BeNumerically("==", 24*60*60))

			g.By("changing accessTokenMaxAgeSeconds inside oauthConfig only")
			hotReloadEditConfig(oc, func(cfg *osinv1.OsinServerConfig) {
				cfg.OAuthConfig.TokenConfig.AccessTokenMaxAgeSeconds = 60 * 60
			})

			g.By("waiting for the reload to be reported")
			o.Expect(hotReloadWaitForEvent(oc, "OAuthConfigReloaded")).To(o.BeTrue())
			o.Expect(hotReloadWaitForMetric(oc, "applied", 1)).To(o.BeTrue())

			g.By("asserting the Pod survived the reload")
			uid, restarts := hotReloadPodState(oc)
			o.Expect(uid).To(o.Equal(initialUID))
			o.Expect(restarts).To(o.Equal(initialRestarts))

			g.By("asserting the new configuration is served")
			token = hotReloadRequestToken(newTokenReqOpts)
			o.Expect(hotReloadTokenExpiresIn(oc, token)).To(o.BeNumerically("==", 60*60))
		})

		g.It("skips a semantically equal rewrite of the configuration [apigroup:oauth.openshift.io]", func() {
			g.By("rewriting oauth.conf with equal content in a different byte layout")
			hotReloadRewriteConfig(oc)

			g.By("waiting for the skip to be reported")
			o.Expect(hotReloadWaitForMetric(oc, "skipped", 1)).To(o.BeTrue())

			g.By("asserting nothing was applied")
			value, err := hotReloadMetricValue(oc, "applied")
			o.Expect(err).ToNot(o.HaveOccurred())
			o.Expect(value).To(o.BeNumerically("==", 0))
			o.Expect(hotReloadEventSeen(oc, "OAuthConfigReloaded")).To(o.BeFalse())

			uid, restarts := hotReloadPodState(oc)
			o.Expect(uid).To(o.Equal(initialUID))
			o.Expect(restarts).To(o.Equal(initialRestarts))
		})

		g.It("keeps serving the last valid configuration when the candidate is invalid [apigroup:oauth.openshift.io]", func() {
			g.By("writing a configuration with two providers of the same name")
			hotReloadEditConfig(oc, func(cfg *osinv1.OsinServerConfig) {
				cfg.OAuthConfig.IdentityProviders = append(cfg.OAuthConfig.IdentityProviders, cfg.OAuthConfig.IdentityProviders[0])
			})

			g.By("waiting for the rejection to be reported")
			o.Expect(hotReloadWaitForEvent(oc, "OAuthConfigRejected")).To(o.BeTrue())
			o.Expect(hotReloadWaitForMetric(oc, "rejected_invalid_config", 1)).To(o.BeTrue())

			g.By("asserting the old configuration keeps serving")
			uid, restarts := hotReloadPodState(oc)
			o.Expect(uid).To(o.Equal(initialUID))
			o.Expect(restarts).To(o.Equal(initialRestarts))
			token := hotReloadRequestToken(newTokenReqOpts)
			o.Expect(hotReloadTokenExpiresIn(oc, token)).To(o.BeNumerically("==", 24*60*60))
		})

		g.It("refuses a change outside the oauthConfig section [apigroup:oauth.openshift.io]", func() {
			g.By("changing the advertised cipher suites")
			hotReloadEditConfig(oc, func(cfg *osinv1.OsinServerConfig) {
				cfg.GenericAPIServerConfig.ServingInfo.CipherSuites = []string{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"}
			})

			g.By("waiting for the refusal to be reported")
			o.Expect(hotReloadWaitForEvent(oc, "OAuthConfigStaticChangeRefused")).To(o.BeTrue())
			o.Expect(hotReloadWaitForMetric(oc, "refused_static_change", 1)).To(o.BeTrue())

			g.By("asserting the old configuration keeps serving")
			uid, restarts := hotReloadPodState(oc)
			o.Expect(uid).To(o.Equal(initialUID))
			o.Expect(restarts).To(o.Equal(initialRestarts))
			token := hotReloadRequestToken(newTokenReqOpts)
			o.Expect(hotReloadTokenExpiresIn(oc, token)).To(o.BeNumerically("==", 24*60*60))
		})

		g.It("applies a session secrets rotation without restarting the Pod [apigroup:oauth.openshift.io]", func() {
			g.By("recording a working login before the rotation")
			token := hotReloadRequestToken(newTokenReqOpts)
			o.Expect(hotReloadTokenExpiresIn(oc, token)).To(o.BeNumerically("==", 24*60*60))

			g.By("rotating the mounted session secrets file")
			hotReloadRotateSessionSecret(oc)

			g.By("waiting for the reload to be reported")
			o.Expect(hotReloadWaitForEvent(oc, "OAuthConfigReloaded")).To(o.BeTrue())
			o.Expect(hotReloadWaitForMetric(oc, "applied", 1)).To(o.BeTrue())

			g.By("asserting the Pod survived the rotation")
			uid, restarts := hotReloadPodState(oc)
			o.Expect(uid).To(o.Equal(initialUID))
			o.Expect(restarts).To(o.Equal(initialRestarts))

			g.By("asserting a later login succeeds against the rotated session store")
			token = hotReloadRequestToken(newTokenReqOpts)
			o.Expect(hotReloadTokenExpiresIn(oc, token)).To(o.BeNumerically("==", 24*60*60))
		})
	})
})

// hotReloadRotateSessionSecret replaces the key material of the session
// secrets Secret the standalone OAuth server mounts. The new material
// keeps the lengths the operand validates: a non-empty authentication
// key and an encryption key of exactly 32 characters. The kubelet
// propagates the Secret change to the mounted file, which is the
// rotation trigger the operand must catch without an event on oauth.conf.
func hotReloadRotateSessionSecret(oc *exutil.CLI) {
	kubeClient := oc.AdminKubeClient()
	secret, err := kubeClient.CoreV1().Secrets(oc.Namespace()).Get(context.Background(), "session-secret", metav1.GetOptions{})
	o.Expect(err).ToNot(o.HaveOccurred())

	rotation := fmt.Sprintf(`{"kind":"SessionSecrets","apiVersion":"v1","secrets":[{"authentication":%q,"encryption":%q}]}`,
		hotReloadRandomBase64(64), hotReloadRandomBase64(24))
	secret.Data["session"] = []byte(rotation)

	_, err = kubeClient.CoreV1().Secrets(oc.Namespace()).Update(context.Background(), secret, metav1.UpdateOptions{})
	o.Expect(err).ToNot(o.HaveOccurred())
}

// hotReloadRandomBase64 returns the base64 of nbytes random bytes, 4/3
// the length in characters, so the session key lengths stay in the
// ranges the operand accepts.
func hotReloadRandomBase64(nbytes int) string {
	buffer := make([]byte, nbytes)
	_, err := rand.Read(buffer)
	o.Expect(err).ToNot(o.HaveOccurred())
	return base64.RawURLEncoding.EncodeToString(buffer)
}

// hotReloadPodState returns the UID and the container restart count of the
// standalone OAuth server Pod. A reload must leave both untouched: the
// process keeps serving, only the published generation swaps.
func hotReloadPodState(oc *exutil.CLI) (types.UID, int32) {
	pod, err := oc.AdminKubeClient().CoreV1().Pods(oc.Namespace()).Get(context.Background(), hotReloadPodName, metav1.GetOptions{})
	o.Expect(err).ToNot(o.HaveOccurred())
	var restarts int32
	for _, status := range pod.Status.ContainerStatuses {
		restarts += status.RestartCount
	}
	return pod.UID, restarts
}

// hotReloadRequestToken performs the token flow against the standalone
// OAuth server with the htpasswd credentials of deployOAuthServer.
func hotReloadRequestToken(newTokenReqOpts utiloauth.NewRequestTokenOptionsFunc) string {
	requestTokenOptions := newTokenReqOpts("testuser", "password")
	requestTokenOptions.TokenFlow = true
	requestTokenOptions.OsinConfig.CodeChallenge = ""
	requestTokenOptions.OsinConfig.CodeChallengeMethod = ""
	requestTokenOptions.OsinConfig.CodeVerifier = ""
	token, err := requestTokenOptions.RequestToken()
	o.Expect(err).ToNot(o.HaveOccurred())
	return token
}

// hotReloadTokenExpiresIn reads the server-side expiry the issued token
// carries. The value follows the accessTokenMaxAgeSeconds the serving
// generation was built with, so it is the behavioral proof of a reload.
func hotReloadTokenExpiresIn(oc *exutil.CLI, token string) int64 {
	tokenObj, err := oc.AdminOAuthClient().OauthV1().OAuthAccessTokens().Get(context.Background(), toTokenName(token), metav1.GetOptions{})
	o.Expect(err).ToNot(o.HaveOccurred())
	return tokenObj.ExpiresIn
}

// hotReloadEditConfig applies mutate to the decoded oauth.conf of the
// standalone OAuth server and updates the mounted ConfigMap. The kubelet
// propagates the new content to the Pod, which is the reload trigger.
func hotReloadEditConfig(oc *exutil.CLI, mutate func(cfg *osinv1.OsinServerConfig)) {
	kubeClient := oc.AdminKubeClient()
	configMap, err := kubeClient.CoreV1().ConfigMaps(oc.Namespace()).Get(context.Background(), "oauth-config", metav1.GetOptions{})
	o.Expect(err).ToNot(o.HaveOccurred())

	cfg := &osinv1.OsinServerConfig{}
	err = json.Unmarshal([]byte(configMap.Data["oauth.conf"]), cfg)
	o.Expect(err).ToNot(o.HaveOccurred())

	mutate(cfg)

	configBytes, err := runtime.Encode(encoder, cfg)
	o.Expect(err).ToNot(o.HaveOccurred())
	configMap.Data["oauth.conf"] = string(configBytes)

	_, err = kubeClient.CoreV1().ConfigMaps(oc.Namespace()).Update(context.Background(), configMap, metav1.UpdateOptions{})
	o.Expect(err).ToNot(o.HaveOccurred())
}

// hotReloadRewriteConfig rewrites oauth.conf with equal content in a
// different byte layout, so the mount refresh fires without a semantic
// change. A skip must be the only outcome.
func hotReloadRewriteConfig(oc *exutil.CLI) {
	kubeClient := oc.AdminKubeClient()
	configMap, err := kubeClient.CoreV1().ConfigMaps(oc.Namespace()).Get(context.Background(), "oauth-config", metav1.GetOptions{})
	o.Expect(err).ToNot(o.HaveOccurred())

	var decoded map[string]interface{}
	err = json.Unmarshal([]byte(configMap.Data["oauth.conf"]), &decoded)
	o.Expect(err).ToNot(o.HaveOccurred())

	rewritten, err := json.MarshalIndent(decoded, "", "  ")
	o.Expect(err).ToNot(o.HaveOccurred())
	if string(rewritten) == configMap.Data["oauth.conf"] {
		rewritten = append(rewritten, '\n')
	}
	configMap.Data["oauth.conf"] = string(rewritten)

	_, err = kubeClient.CoreV1().ConfigMaps(oc.Namespace()).Update(context.Background(), configMap, metav1.UpdateOptions{})
	o.Expect(err).ToNot(o.HaveOccurred())
}

// hotReloadWaitForEvent waits for a reload event of the given reason that
// involves the standalone OAuth server Pod.
func hotReloadWaitForEvent(oc *exutil.CLI, reason string) bool {
	return hotReloadPoll(func() (bool, error) {
		return hotReloadEventSeen(oc, reason), nil
	})
}

func hotReloadEventSeen(oc *exutil.CLI, reason string) bool {
	events, err := oc.AdminKubeClient().CoreV1().Events(oc.Namespace()).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		return false
	}
	for i := range events.Items {
		event := &events.Items[i]
		if event.Reason != reason {
			continue
		}
		if event.InvolvedObject.Kind == "Pod" && event.InvolvedObject.Name == hotReloadPodName {
			return true
		}
	}
	return false
}

// hotReloadWaitForMetric waits until the reload counter for the given
// outcome reaches at least the wanted value.
func hotReloadWaitForMetric(oc *exutil.CLI, outcome string, want float64) bool {
	return hotReloadPoll(func() (bool, error) {
		value, err := hotReloadMetricValue(oc, outcome)
		if err != nil {
			return false, nil
		}
		return value >= want, nil
	})
}

// hotReloadMetricValue scrapes the /metrics endpoint of the standalone
// OAuth server through its route and returns the value of
// openshift_auth_config_reload_count for the given outcome. The scrape
// uses the prometheus-k8s service account token, the same identity
// cluster monitoring scrapes the managed operand with.
func hotReloadMetricValue(oc *exutil.CLI, outcome string) (float64, error) {
	token, err := promhelpers.RequestPrometheusServiceAccountAPIToken(context.Background(), oc)
	if err != nil {
		return 0, err
	}

	route, err := oc.AdminRouteClient().RouteV1().Routes(oc.Namespace()).Get(context.Background(), hotReloadRoute, metav1.GetOptions{})
	if err != nil {
		return 0, err
	}

	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://%s/metrics", route.Spec.Host), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", token))

	// The route certificate is signed by the cluster ingress CA. Its
	// chain is not the concern of this scrape, the response body is.
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("scraping the oauth server metrics endpoint returned %s", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err
	}
	return hotReloadParseCounter(body, outcome)
}

// hotReloadParseCounter reads the openshift_auth_config_reload_count
// sample for the given outcome out of a Prometheus text exposition.
func hotReloadParseCounter(body []byte, outcome string) (float64, error) {
	metricPrefix := fmt.Sprintf("openshift_auth_config_reload_count{outcome=\"%s\"}", outcome)
	for _, line := range strings.Split(string(body), "\n") {
		if !strings.HasPrefix(line, metricPrefix) {
			continue
		}
		var value float64
		if _, err := fmt.Sscanf(strings.TrimPrefix(line, metricPrefix), " %g", &value); err != nil {
			return 0, fmt.Errorf("parsing the reload counter sample %q: %w", line, err)
		}
		return value, nil
	}
	return 0, fmt.Errorf("no sample for openshift_auth_config_reload_count with outcome %q", outcome)
}

func hotReloadPoll(condition func() (bool, error)) bool {
	err := wait.PollImmediate(hotReloadInterval, hotReloadTimeout, condition)
	return err == nil
}
