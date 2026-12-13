// Command server is the Dad Joke control-plane HTTP server.
//
//	server                     run HTTP (:8080) with ControlAPI + AgentAPI
//	server bootstrap --tenant  create a tenant and first dj_pat_ API key
//	server create-user         create a tenant + email/password user
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/barzoj/dad-joke/internal/bootstrap"
	"github.com/barzoj/dad-joke/internal/createuser"
	"github.com/barzoj/dad-joke/internal/mailer"
	"github.com/barzoj/dad-joke/internal/oauth"
	"github.com/barzoj/dad-joke/internal/policyassign"
	"github.com/barzoj/dad-joke/internal/policycatalog"
	"github.com/barzoj/dad-joke/internal/policyprofile"
	"github.com/barzoj/dad-joke/internal/pwreset"
	"github.com/barzoj/dad-joke/internal/server"
	"github.com/barzoj/dad-joke/internal/store"
	mongostore "github.com/barzoj/dad-joke/internal/store/mongo"

	_ "time/tzdata" // embed IANA zones for distroless / minimal images
)

// startupReconcileTimeout bounds the one-shot background reconcile started
// after the HTTP listener is up. Independent of the 15s open/seed timeout.
const startupReconcileTimeout = 2 * time.Minute

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "bootstrap":
			return runBootstrap(args[1:])
		case "create-user":
			return runCreateUser(args[1:])
		}
	}
	return runServe(args)
}

func mongoConfigFromEnv() (mongostore.Config, error) {
	uri := strings.TrimSpace(os.Getenv("DAD_JOKE_MONGODB_URI"))
	if uri == "" {
		uri = "mongodb://127.0.0.1:27017"
	}
	db := strings.TrimSpace(os.Getenv("DAD_JOKE_MONGODB_DATABASE"))
	retention, err := factsRetentionDaysFromEnv()
	if err != nil {
		return mongostore.Config{}, err
	}
	return mongostore.Config{URI: uri, Database: db, FactsRetentionDays: retention}, nil
}

// factsRetentionDaysFromEnv reads DAD_JOKE_FACTS_RETENTION_DAYS (default 30, valid 1..365).
// Invalid values return an error so the process exits before listening.
func factsRetentionDaysFromEnv() (int, error) {
	raw := strings.TrimSpace(os.Getenv("DAD_JOKE_FACTS_RETENTION_DAYS"))
	if raw == "" {
		return store.FactRetentionDaysDefault, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("DAD_JOKE_FACTS_RETENTION_DAYS must be an integer 1..%d, got %q", store.FactRetentionDaysMax, raw)
	}
	if n < store.FactRetentionDaysMin || n > store.FactRetentionDaysMax {
		return 0, fmt.Errorf("DAD_JOKE_FACTS_RETENTION_DAYS must be %d..%d, got %d", store.FactRetentionDaysMin, store.FactRetentionDaysMax, n)
	}
	return n, nil
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	addr := fs.String("addr", envOr("DAD_JOKE_HTTP_ADDR", ":8080"), "HTTP listen address")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	mongoCfg, err := mongoConfigFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "server: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	openCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	st, err := mongostore.Open(openCtx, mongoCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "server: open store: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close(context.Background()) }()

	if err := st.EnsureIndexes(openCtx); err != nil {
		fmt.Fprintf(os.Stderr, "server: ensure indexes: %v\n", err)
		return 1
	}
	if err := policycatalog.Seed(openCtx, st); err != nil {
		fmt.Fprintf(os.Stderr, "server: seed policy catalog: %v\n", err)
		return 1
	}
	if _, err := policyprofile.Seed(openCtx, st); err != nil {
		fmt.Fprintf(os.Stderr, "server: seed policy profiles: %v\n", err)
		return 1
	}
	// openCtx ends here: reconcile must not share that 15s budget.
	cancel()

	allowSignup := envBool("ALLOW_SIGNUP", true)
	cookieSecure := envBool("COOKIE_SECURE", true)
	publicBaseURL := strings.TrimSpace(os.Getenv("DAD_JOKE_PUBLIC_BASE_URL"))
	logger := log.New(os.Stderr, "server: ", log.LstdFlags|log.Lmsgprefix)
	mail, err := mailerFromEnv(logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "server: %v\n", err)
		return 1
	}
	tokenTTL, err := pwreset.ParseTokenTTL(os.Getenv("DAD_JOKE_PASSWORD_RESET_TOKEN_TTL"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "server: %v\n", err)
		return 1
	}
	cimdCfg, err := cimdConfigFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "server: %v\n", err)
		return 1
	}
	srv, err := server.New(server.Config{
		Addr:                  *addr,
		Store:                 st,
		Log:                   logger,
		AllowSignup:           &allowSignup,
		CookieSecure:          &cookieSecure,
		FactsRetentionDays:    mongoCfg.FactsRetentionDays,
		PublicBaseURL:         publicBaseURL,
		CIMD:                  cimdCfg,
		Mailer:                mail,
		PasswordResetTokenTTL: tokenTTL,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "server: %v\n", err)
		return 1
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "server: listen: %v\n", err)
		return 1
	}
	log.Printf("listening on %s", ln.Addr().String())

	// policies is derived: one-shot reconcile of ALL assignments after the
	// listener is up. Own deadline from the shutdown context; errors are
	// logged without secrets and never fail startup or block readiness.
	startAssignmentReconcile(ctx, st)

	if err := srv.Serve(ctx, ln); err != nil {
		fmt.Fprintf(os.Stderr, "server: %v\n", err)
		return 1
	}
	return 0
}

// startAssignmentReconcile runs ReconcileAll once in a goroutine with its own
// timeout derived from shutdownCtx. Per-machine / aggregated errors are logged
// only — they never stop the process from serving.
func startAssignmentReconcile(shutdownCtx context.Context, st store.Store) {
	go runAssignmentReconcile(shutdownCtx, &policyassign.Service{Store: st}, log.Printf)
}

func runAssignmentReconcile(shutdownCtx context.Context, svc *policyassign.Service, logf func(string, ...any)) {
	rctx, cancel := context.WithTimeout(shutdownCtx, startupReconcileTimeout)
	defer cancel()
	if _, err := svc.ReconcileAll(rctx); err != nil {
		logf("server: reconcile assignments: %v", err)
	}
}

func runBootstrap(args []string) int {
	fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	tenant := fs.String("tenant", "", "tenant name to create")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*tenant) == "" {
		fmt.Fprintln(os.Stderr, "bootstrap: --tenant is required")
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	mongoCfg, err := mongoConfigFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "bootstrap: %v\n", err)
		return 1
	}
	st, err := mongostore.Open(ctx, mongoCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bootstrap: open store: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close(context.Background()) }()

	if err := st.EnsureIndexes(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "bootstrap: ensure indexes: %v\n", err)
		return 1
	}

	res, err := bootstrap.Run(ctx, st, *tenant)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bootstrap: %v\n", err)
		return 1
	}
	// Raw key printed once to stdout only — never to logs.
	if err := bootstrap.PrintRawKey(os.Stdout, res.RawKey); err != nil {
		fmt.Fprintf(os.Stderr, "bootstrap: write key: %v\n", err)
		return 1
	}
	return 0
}

func runCreateUser(args []string) int {
	fs := flag.NewFlagSet("create-user", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	email := fs.String("email", "", "user email")
	passFlag := fs.String("password", "", "user password (prefer DAD_JOKE_CREATE_USER_PASSWORD env)")
	tenantName := fs.String("tenant-name", "", "optional tenant name (default: email)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*email) == "" {
		fmt.Fprintln(os.Stderr, "create-user: --email is required")
		return 2
	}
	pass := strings.TrimSpace(*passFlag)
	if pass == "" {
		pass = strings.TrimSpace(os.Getenv("DAD_JOKE_CREATE_USER_PASSWORD"))
	}
	if pass == "" {
		fmt.Fprintln(os.Stderr, "create-user: password via --password or DAD_JOKE_CREATE_USER_PASSWORD is required")
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	mongoCfg, err := mongoConfigFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "create-user: %v\n", err)
		return 1
	}
	st, err := mongostore.Open(ctx, mongoCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "create-user: open store: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close(context.Background()) }()

	if err := st.EnsureIndexes(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "create-user: ensure indexes: %v\n", err)
		return 1
	}

	res, err := createuser.Run(ctx, st, *email, pass, *tenantName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "create-user: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(os.Stdout, "created user %s (tenant %s)\n", res.UserID, res.TenantID)
	return 0
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

// cimdConfigFromEnv loads OAuth CIMD knobs. AllowLoopback is test-only and
// defaults false. Optional timeout / size / cache TTL keep production defaults
// when unset or invalid (invalid non-empty values fail startup).
func cimdConfigFromEnv() (oauth.CIMDConfig, error) {
	cfg := oauth.CIMDConfig{
		AllowLoopback: envBool("DAD_JOKE_OAUTH_CIMD_ALLOW_LOOPBACK", false),
	}
	if raw := strings.TrimSpace(os.Getenv("DAD_JOKE_OAUTH_CIMD_FETCH_TIMEOUT")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < time.Second || d > time.Minute {
			return oauth.CIMDConfig{}, fmt.Errorf("DAD_JOKE_OAUTH_CIMD_FETCH_TIMEOUT must be 1s..1m, got %q", raw)
		}
		cfg.FetchTimeout = d
	}
	if raw := strings.TrimSpace(os.Getenv("DAD_JOKE_OAUTH_CIMD_MAX_BYTES")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 1024 || n > 1<<20 {
			return oauth.CIMDConfig{}, fmt.Errorf("DAD_JOKE_OAUTH_CIMD_MAX_BYTES must be 1024..1048576, got %q", raw)
		}
		cfg.MaxBytes = n
	}
	if raw := strings.TrimSpace(os.Getenv("DAD_JOKE_OAUTH_CIMD_CACHE_TTL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < time.Second || d > 24*time.Hour {
			return oauth.CIMDConfig{}, fmt.Errorf("DAD_JOKE_OAUTH_CIMD_CACHE_TTL must be 1s..24h, got %q", raw)
		}
		cfg.CacheTTL = d
	}
	return cfg, nil
}

// mailerFromEnv builds SMTP or (explicit) log delivery. Nil when disabled.
func mailerFromEnv(logger *log.Logger) (mailer.Mailer, error) {
	cfg := mailer.Config{
		Host:     strings.TrimSpace(os.Getenv("DAD_JOKE_SMTP_HOST")),
		Username: strings.TrimSpace(os.Getenv("DAD_JOKE_SMTP_USERNAME")),
		Password: os.Getenv("DAD_JOKE_SMTP_PASSWORD"),
		From:     strings.TrimSpace(os.Getenv("DAD_JOKE_SMTP_FROM")),
		TLSMode:  strings.TrimSpace(os.Getenv("DAD_JOKE_SMTP_TLS")),
	}
	if portRaw := strings.TrimSpace(os.Getenv("DAD_JOKE_SMTP_PORT")); portRaw != "" {
		n, err := strconv.Atoi(portRaw)
		if err != nil || n <= 0 || n > 65535 {
			return nil, fmt.Errorf("DAD_JOKE_SMTP_PORT must be 1..65535, got %q", portRaw)
		}
		cfg.Port = n
	}
	if cfg.Enabled() {
		return mailer.NewSMTP(cfg)
	}
	if envBool("DAD_JOKE_PASSWORD_RESET_LOG_LINK", false) {
		logger.Printf("password reset: DAD_JOKE_PASSWORD_RESET_LOG_LINK enabled (dev-only; emails are logged, not delivered)")
		return mailer.LogMailer{Log: logger}, nil
	}
	return nil, nil
}
