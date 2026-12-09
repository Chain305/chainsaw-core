package cli

// ci_token.go: `chainsaw ci token` and `chainsaw ci docker-credential-helper`.
//
// Keyless CI: the job's own OIDC token is exchanged at the Chainsaw
// server's POST /api/auth/ci/token for a short-lived repository credential
// (at most 1 h) bound by a trust rule. Nothing long-lived is stored in CI.
// The credential cannot be refreshed, only minted again, so a long build
// mints a fresh one before each publish step: `chainsaw ci token`, or the
// credential helper, which mints on every `get`.
//
// Where the OIDC token comes from, in order:
//   - --id-token-env NAME: the variable a CI system filled with an ID token
//     (GitLab `id_tokens:`, Bitrise, or one fetched by an earlier step);
//   - GitHub Actions (github.com and GitHub Enterprise Server): requested
//     from ACTIONS_ID_TOKEN_REQUEST_URL with ACTIONS_ID_TOKEN_REQUEST_TOKEN
//     and the audience (the job needs `permissions: id-token: write`).

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/chain305/chainsaw-core/httpclient"
)

// ciMint is the exchange's answer.
type ciMint struct {
	Token     string `json:"token"`
	Username  string `json:"username"`
	ClientID  string `json:"client_id"`
	ExpiresAt string `json:"expires_at"`
	ExpiresIn int    `json:"expires_in"`
}

type ciTokenOpts struct {
	audience, server, clientID, org, idTokenEnv string
}

// ciAudienceEnv / ciServerEnv let a job set the options once.
const (
	ciAudienceEnv = "CHAINSAW_CI_AUDIENCE"
	ciServerEnv   = "CHAINSAW_CI_SERVER"
)

func (o ciTokenOpts) resolved() (ciTokenOpts, error) {
	if o.audience == "" {
		o.audience = os.Getenv(ciAudienceEnv)
	}
	if o.server == "" {
		o.server = os.Getenv(ciServerEnv)
	}
	if o.server == "" {
		// The exchange sits on the audience's base: <base>/@<org>.
		if base, _, ok := strings.Cut(o.audience, "/@"); ok {
			o.server = base
		}
	}
	o.server = strings.TrimRight(o.server, "/")
	if o.server == "" {
		return o, errors.New("set --audience (" + ciAudienceEnv + ", e.g. https://chain305.com/chainproxy/@acme, shown on the CI trust rules page) or --server")
	}
	return o, nil
}

// ciHTTP is the CLI's client: it reaches private servers by design.
func ciHTTP() *http.Client {
	return httpclient.New(httpclient.WithTimeout(30*time.Second),
		httpclient.WithoutSSRFGuard("CLI on a developer machine; must reach private registries and VPC installs"))
}

// ciIDToken returns the CI job's OIDC token.
func ciIDToken(ctx context.Context, client *http.Client, o ciTokenOpts) (string, error) {
	if o.idTokenEnv != "" {
		if v := strings.TrimSpace(os.Getenv(o.idTokenEnv)); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("%s is empty", o.idTokenEnv)
	}
	reqURL, reqTok := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if reqURL == "" || reqTok == "" {
		return "", errors.New("no OIDC token: not a GitHub Actions job with `permissions: id-token: write` (ACTIONS_ID_TOKEN_REQUEST_URL is unset); on another CI pass --id-token-env")
	}
	if o.audience == "" {
		return "", errors.New("--audience is required to request a GitHub Actions OIDC token")
	}
	u, err := url.Parse(reqURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("audience", o.audience)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+reqTok)
	var out struct {
		Value string `json:"value"`
	}
	if err := ciDoJSON(client, req, &out); err != nil {
		return "", fmt.Errorf("request the GitHub Actions OIDC token: %w", err)
	}
	if out.Value == "" {
		return "", errors.New("GitHub Actions returned no OIDC token")
	}
	return out.Value, nil
}

// ciExchange swaps the OIDC token for a Chainsaw credential.
func ciExchange(ctx context.Context, client *http.Client, o ciTokenOpts, idToken string) (ciMint, error) {
	body := map[string]string{"token": idToken}
	if o.clientID != "" {
		body["client_id"] = o.clientID
	}
	if o.org != "" {
		body["org"] = o.org
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.server+"/api/auth/ci/token", bytes.NewReader(b))
	if err != nil {
		return ciMint{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	var m ciMint
	if err := ciDoJSON(client, req, &m); err != nil {
		return ciMint{}, fmt.Errorf("exchange at %s: %w", o.server, err)
	}
	if m.Token == "" {
		return ciMint{}, errors.New("the exchange returned no credential")
	}
	if m.Username == "" {
		m.Username = m.ClientID
	}
	return m, nil
}

func ciDoJSON(client *http.Client, req *http.Request, out any) error {
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Message string `json:"message"`
			Error   string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		msg := e.Message
		if msg == "" {
			msg = e.Error
		}
		return fmt.Errorf("HTTP %d %s", resp.StatusCode, msg)
	}
	return json.Unmarshal(raw, out)
}

// ciMintFresh is one OIDC token request plus one exchange.
func ciMintFresh(ctx context.Context, o ciTokenOpts) (ciMint, error) {
	o, err := o.resolved()
	if err != nil {
		return ciMint{}, err
	}
	client := ciHTTP()
	idTok, err := ciIDToken(ctx, client, o)
	if err != nil {
		return ciMint{}, err
	}
	return ciExchange(ctx, client, o, idTok)
}

func ciCmd() *cobra.Command {
	var o ciTokenOpts
	var asJSON bool
	ci := &cobra.Command{
		Use:     "ci",
		GroupID: GrpConfig,
		Short:   "Keyless CI credentials: exchange the job's OIDC token for a short-lived Chainsaw credential",
	}
	ci.PersistentFlags().StringVar(&o.audience, "audience", "", "OIDC audience the trust rule expects, <base>/@<org> ("+ciAudienceEnv+")")
	ci.PersistentFlags().StringVar(&o.server, "server", "", "Chainsaw base URL serving /api/auth/ci/token; default: the audience's base ("+ciServerEnv+")")
	ci.PersistentFlags().StringVar(&o.clientID, "client-id", "", "pick the template client when several trust rules match")
	ci.PersistentFlags().StringVar(&o.org, "org", "", "org slug (Azure DevOps only: its audience cannot name the org)")
	ci.PersistentFlags().StringVar(&o.idTokenEnv, "id-token-env", "", "read the OIDC token from this variable (GitLab id_tokens, Bitrise); default: request it from GitHub Actions")

	token := &cobra.Command{
		Use:   "token",
		Short: "Print a freshly minted credential (lives at most 1 h; mint again before a late publish step)",
		Long: `Print a freshly minted Chainsaw credential for this CI job.

It is the trust rule's template client: use it as a Bearer token, or as the
password with the client id as the username. It lives at most one hour and
cannot be refreshed, so a long build runs this again before each publish
step. In GitHub Actions mask it before use:

  token=$(chainsaw ci token --audience "$AUD")
  echo "::add-mask::$token"`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			m, err := ciMintFresh(cmd.Context(), o)
			if err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(m)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), m.Token)
			return err
		},
	}
	token.Flags().BoolVar(&asJSON, "json", false, "print token, username, client_id and expiry as JSON")

	helper := &cobra.Command{
		Use:   "docker-credential-helper <get|store|erase|list>",
		Short: "Docker credential helper that mints a fresh credential on every get",
		Long: `A Docker credential helper (the docker-credential-* protocol) that mints a
fresh credential for every "get", so a push late in a long build never meets
an expired one. Docker runs helpers named docker-credential-<name> from PATH;
install a two-line wrapper and point the registry at it:

  printf '#!/bin/sh\nexec chainsaw ci docker-credential-helper "$@"\n' > ~/bin/docker-credential-chainsaw
  chmod +x ~/bin/docker-credential-chainsaw
  # ~/.docker/config.json: {"credHelpers": {"<registry host>": "chainsaw"}}

Set ` + ciAudienceEnv + ` (and ` + ciServerEnv + ` if needed) in the job's environment:
Docker passes the helper no flags. store and erase do nothing (nothing is
stored); list is empty.`,
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDockerCredentialHelper(cmd.Context(), args[0], o, cmd.InOrStdin(), cmd.OutOrStdout(), ciMintFresh)
		},
	}
	ci.AddCommand(token, helper)
	return ci
}

func init() {
	rootCmd.AddCommand(ciCmd())
}

// runDockerCredentialHelper speaks the docker-credential-helpers protocol:
// get reads the server URL on stdin and writes {ServerURL, Username,
// Secret}; store and erase consume stdin and succeed; list writes {}.
func runDockerCredentialHelper(ctx context.Context, action string, o ciTokenOpts, in io.Reader, out io.Writer,
	mint func(context.Context, ciTokenOpts) (ciMint, error)) error {
	switch action {
	case "get":
		line, err := bufio.NewReader(io.LimitReader(in, 4096)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		server := strings.TrimSpace(line)
		if server == "" {
			return errors.New("docker-credential-helper get: no server URL on stdin")
		}
		m, err := mint(ctx, o)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]string{"ServerURL": server, "Username": m.Username, "Secret": m.Token})
	case "store", "erase":
		_, _ = io.Copy(io.Discard, io.LimitReader(in, 1<<16))
		return nil
	case "list":
		_, err := fmt.Fprintln(out, "{}")
		return err
	}
	return fmt.Errorf("docker-credential-helper: unknown action %q (get, store, erase, list)", action)
}
