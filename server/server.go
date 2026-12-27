package server

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"database/sql/driver"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	cache "github.com/go-pkgz/expirable-cache/v3"
	"github.com/go-playground/validator"
	"github.com/gorilla/sessions"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/lexicon"
	"github.com/haileyok/cocoon/internal/outbound"
	"github.com/haileyok/cocoon/internal/password"
	"github.com/haileyok/cocoon/internal/sigmemo"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/internal/xrpcclient"
	"github.com/haileyok/cocoon/internal/yubicloud"
	"github.com/haileyok/cocoon/metrics"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/client"
	"github.com/haileyok/cocoon/oauth/dpop"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/haileyok/cocoon/oauth/scopes"
	"github.com/haileyok/cocoon/plc"
	"github.com/jcalabro/atmos"
	echo_session "github.com/labstack/echo-contrib/session"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
	sqlite3 "github.com/mattn/go-sqlite3"
	"golang.org/x/sync/singleflight"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

const (
	AccountSessionMaxAge = 30 * 24 * time.Hour // one week
	// Match the reference PDS's http-terminator HTTP grace period.
	shutdownGracePeriod = time.Second
)

type S3Config struct {
	BackupsEnabled   bool
	BlobstoreEnabled bool
	Endpoint         string
	Region           string
	Bucket           string
	AccessKey        string
	SecretKey        string
	CDNUrl           string
}

// What the signatures remembered may take. 8 MB are 260,000 access tokens: half
// of 500,000 accounts may use theirs within its two hours. Space credentials
// have a table of their own, since anyone can make good ones, for a space of
// their own, and push out others.
const (
	sessionSignatureMemory = 8 << 20
	// Refresh tokens are remembered when they are issued, and come back two hours later.
	// With 100,000 in that time 93% are still here then, with 200,000 half, and with
	// 500,000 hardly any. They have a table of their own so as not to push out access
	// tokens in use.
	refreshSignatureMemory    = 8 << 20
	credentialSignatureMemory = 4 << 20
	// A client that signs each request anew fills this one, so credentials have
	// theirs apart.
	requestSignatureMemory = 4 << 20
)

type Server struct {
	// jtiSweptAt is when useSpaceTokenOnce last deleted expired jtis (unix s).
	jtiSweptAt atomic.Int64

	// readAheads is what slow clients have yet to take of their downloads. Uploads
	// in memory count there, too.
	readAheads readAheads
	// exportReads is what exports have the disk read before they come to it.
	exportReads readLimit
	// passwords hashes every password of a request.
	passwords password.Queue

	// agentLimits counts agents each principal created in the last hour.
	agentLimits agentLimiter
	// loginLimits counts password attempts per client, and per identifier
	// and client.
	loginLimits loginLimiter
	// adminGuesses counts wrong admin passwords per client (admin_login.go).
	adminGuesses adminGuesses
	// serviceAuthRefresh bounds forced DID refetches after a failed
	// service-auth signature.
	serviceAuthRefresh refreshLimiter
	// signerDocs has checkSigner look an account up once for requests at once.
	signerDocs singleflight.Group
	// deleteAccountLimits counts deleteAccount calls per client /64 and /48.
	deleteAccountLimits limitPool
	// fetchLimits counts the documents of others that are fetched for requests
	// without a login, per client /64 and /48.
	fetchLimits limitPool
	// notifyRepoUpdateLimits and notifyRevokedLimits count unauthenticated
	// space notifications per service-auth issuer.
	notifyRepoUpdateLimits spaceNotifyLimiter
	notifyRevokedLimits    spaceNotifyLimiter
	// spaceWriteLimiter counts each account's space writes, if it is enabled.
	spaceWriteLimiter spaceWriteLimiter
	oauthLimits       oauthLimiter
	// lastRequestExpiry is when the last OAuth authorization request expires,
	// in Unix nanoseconds. See authorizationRequestExpires.
	lastRequestExpiry atomic.Int64

	http   *http.Client
	httpd  *http.Server
	listen func(ctx context.Context, addr string) (net.Listener, error) // nil means serveListener; tests swap it
	// mapDatabase: see mappedReads.
	mapDatabase bool
	wholeReads  wholeReads
	// preloadFile is db.Preload if nil; tests swap it.
	preloadFile func(ctx context.Context, sqlDB *sql.DB, pace db.Pace) (db.Preloaded, error)
	// slowestPreload is the longest that reading the file took so far, without pauses.
	slowestPreload atomic.Int64
	echo           *echo.Echo
	// limitedAfterAuth holds the routes whose body handleMethod limits, and so
	// requestBodyLimit doesn't. It is written only while routes are registered.
	limitedAfterAuth map[string]bool
	db               *db.DB
	plcClient        *plc.Client
	logger           *slog.Logger
	config           *config
	privateKey       *ecdsa.PrivateKey
	publicJwk        jwk.Key
	publicKid        string
	sessionMAC       sessionMAC   // signs session tokens with HS256
	sessionSigs      *sigmemo.Set // of access tokens signed with ES256
	refreshSigs      *sigmemo.Set // of refresh tokens signed with ES256
	credentialSigs   *sigmemo.Set // of space credentials
	requestSigs      *sigmemo.Set // of requests with a space credential
	signingKeys      signingKeys  // of accounts
	repoman          *RepoMan
	oauthProvider    *provider.Provider
	evtman           *firehose.EventManager
	evtpersister     *DbPersister
	passport         *identity.Passport
	scopeResolver    scopes.PermissionSetResolver
	// spaceTypes resolves space type declarations; nil uses scopeResolver.
	spaceTypes    scopes.SpaceTypeResolver
	fallbackProxy string

	// yubiCloud checks YubiKey OTPs with Yubico, so factory keys can be
	// registered by tapping them. Nil when no Yubico API key is configured.
	yubiCloud *yubicloud.Client

	repoWriteLocks keyedMutexes // by DID; shared by writes and imports
	repoGates      repoGates
	oldBlocks      repoGates // shut for repos that still have blocks of the one before an import
	// handleUpdateLocks, by DID: one handle update per account.
	handleUpdateLocks keyedMutexes
	// handleLocks: one signup or update at a time that claims a handle, so
	// that none publishes in PLC a handle another is about to take.
	handleLocks keyedLocks

	accountDeletions accountDeletions
	// imports lets one importRepo at a time be parsed and stored.
	imports      importQueue
	relayStreams relayStreams

	// spaceJobs tracks notification fan-out and post-commit S3 cleanup.
	spaceJobs spaceJobs
	// spaceWorker resends failed write notifications.
	spaceWorker spaceWorker
	// spaceFetchHTTP fetches client metadata and JWKS for client
	// attestations. Nil uses the SSRF-guarded client.
	spaceFetchHTTP     *http.Client
	attestationClients attestationClients
	// spaceHTTP sends space requests to endpoints DID documents name
	// (managing apps, notification recipients, space hosts). Nil uses the
	// SSRF-guarded client.
	spaceHTTP     *http.Client
	spaceHTTPOnce sync.Once

	spacesMigration *spacesMigrationPublisher
	healthCounts    healthCounts

	// Responses from other services are forwarded with this client. It is never
	// nil in production: the proxy paths must not fall back to
	// http.DefaultClient, which has no response-header timeout.
	proxyHTTPClient *http.Client

	// lastRequestCrawl is when the last requestCrawl round was started.
	lastRequestCrawl time.Time
	requestCrawlMu   sync.Mutex

	// Display names of OAuth clients for the account page.
	clientDisplays    cache.Cache[string, clientDisplay]
	clientDisplayOnce sync.Once

	dbName         string
	dbType         string
	s3Config       *S3Config
	s3ClientMu     sync.Mutex
	s3CachedClient *s3.Client
	s3CachedConfig S3Config
	s3DeleteOnce   sync.Once
	s3DeleteSlots  chan struct{}
	s3Pending      s3PendingDeletes

	// unauthLimits counts unauthenticated password reset requests and key
	// reservations, per client IP and per mailbox; see unauth_limits.go.
	unauthLimits unauthLimiters
	// limitClock, if set, is the time unauthLimits, oauthLimits and
	// deleteAccountLimits count at; for tests.
	limitClock func() time.Time
	// noRecentBlocks is set once recent_blocks has no row, as this version adds
	// none.
	noRecentBlocks atomic.Bool
	olderVersions  olderVersions

	// resetMail sends password reset mail for requests made without a
	// session, one at a time, from a bounded queue.
	resetMail mailQueue
	// sendResetMail sends a password reset code; nil means
	// sendPasswordReset. Tests replace it to see what is sent.
	sendResetMail func(email, handle, code string) error

	// smtpAddr, smtpAuth and smtpTimeout are what sendMail needs. smtpAddr is
	// empty if there is no mail server; a zero smtpTimeout means
	// defaultSMTPTimeout.
	smtpAddr    string
	smtpAuth    smtp.Auth
	smtpTimeout time.Duration
	// smtpDial dials the SMTP server; nil means a net.Dialer. For tests.
	smtpDial func(ctx context.Context, network, addr string) (net.Conn, error)
}

type Args struct {
	// Logger receives every record the server writes, including gorm's. Its
	// handler's level is the server's log level.
	Logger *slog.Logger

	Addr            string // TCP address (":8080") or "unix:/path/to/socket"
	DbName          string
	DbType          string
	SqliteSyncFull  bool // synchronous=FULL instead of NORMAL on every SQLite connection
	SqliteNoMmap    bool // read the database file with system calls alone; see db.SQLitePool.MapReads
	DatabaseURL     string
	Version         string
	Did             string
	Hostname        string
	HandleDomains   []string
	RotationKeyPath string
	JwkPath         string
	ContactEmail    string
	Relays          []string
	AdminPassword   string
	RequireInvite   bool
	BlobUploadLimit int64

	SmtpUser  string
	SmtpPass  string
	SmtpHost  string
	SmtpPort  string
	SmtpEmail string
	SmtpName  string

	S3Config *S3Config

	SessionSecret    string
	SessionCookieKey string
	// SessionHS256 signs new session tokens with HS256 instead of ES256. Both are accepted
	// either way.
	SessionHS256 bool

	BlockstoreVariant BlockstoreVariant
	FallbackProxy     string
	ModProxy          string
	ReportProxy       string
	AppViewCDNPattern string

	// PlcURL is the PLC directory used for creating, updating, and resolving
	// did:plc identities. Empty defaults to identity.DefaultPlcURL.
	PlcURL string

	// YubicoClientID and YubicoAPIKey (base64) let YubiKeys be checked with
	// Yubico's YubiCloud service, so they can be added by tapping them. Get
	// both from https://upgrade.yubico.com/getapikey/. Leave both empty to
	// only accept YubiKeys programmed with a secret this server stores.
	YubicoClientID string
	YubicoAPIKey   string

	// AgentPrincipals are the DIDs of accounts here that may create agent
	// accounts with at.hailey.cocoon.createAgent. Empty turns it off.
	AgentPrincipals []string
	// AgentsPerHour bounds how many agents one principal creates an hour
	// (default 120).
	AgentsPerHour int

	// SpacesMigration paces publishing the #atproto_kem keys of accounts
	// created before they existed.
	SpacesMigration SpacesMigrationConfig

	// SpaceWriteLimits limits each account's space writes by the hour and day.
	SpaceWriteLimits bool
}

type config struct {
	Version           string
	Did               string
	Hostname          string
	HandleDomains     []string
	ContactEmail      string
	EnforcePeering    bool
	Relays            []string
	AdminPassword     string
	RequireInvite     bool
	BlobUploadLimit   int64
	SmtpEmail         string
	SmtpName          string
	SessionCookieKey  string
	SessionHS256      bool
	BlockstoreVariant BlockstoreVariant
	FallbackProxy     string
	ModProxy          string
	ReportProxy       string
	AppViewCDNPattern string
	AgentPrincipals   []string
	AgentsPerHour     int
	SpacesMigration   SpacesMigrationConfig
}

type CustomValidator struct {
	validator *validator.Validate
}

type ValidationError struct {
	error
	Field string
	Tag   string
}

func (cv *CustomValidator) Validate(i any) error {
	if err := cv.validator.Struct(i); err != nil {
		var validateErrors validator.ValidationErrors
		if errors.As(err, &validateErrors) && len(validateErrors) > 0 {
			first := validateErrors[0]
			return ValidationError{
				error: err,
				Field: first.Field(),
				Tag:   first.Tag(),
			}
		}

		return err
	}

	return nil
}

//go:embed templates/*
var templateFS embed.FS

//go:embed static/*
var staticFS embed.FS

type TemplateRenderer struct {
	templates    *template.Template
	isDev        bool
	templatePath string
	hostname     string
}

var templateFuncs = template.FuncMap{
	// initial is the first letter of a name, for avatar placeholders.
	"initial": func(s string) string {
		s = strings.TrimLeft(s, "@ ")
		for _, r := range s {
			return strings.ToUpper(string(r))
		}
		return "?"
	},
}

func (s *Server) loadTemplates() {
	absPath, _ := filepath.Abs("server/templates/*.html")
	if s.config.Version == "dev" {
		tmpl := template.Must(template.New("").Funcs(templateFuncs).ParseGlob(absPath))
		s.echo.Renderer = &TemplateRenderer{
			templates:    tmpl,
			isDev:        true,
			templatePath: absPath,
			hostname:     s.config.Hostname,
		}
	} else {
		tmpl := template.Must(template.New("").Funcs(templateFuncs).ParseFS(templateFS, "templates/*.html"))
		s.echo.Renderer = &TemplateRenderer{
			templates: tmpl,
			isDev:     false,
			hostname:  s.config.Hostname,
		}
	}
}

func (t *TemplateRenderer) Render(w io.Writer, name string, data any, c echo.Context) error {
	if t.isDev {
		tmpl, err := template.New("").Funcs(templateFuncs).ParseGlob(t.templatePath)
		if err != nil {
			return err
		}
		t.templates = tmpl
	}

	if viewContext, isMap := data.(map[string]any); isMap {
		viewContext["reverse"] = c.Echo().Reverse
		if _, ok := viewContext["Hostname"]; !ok {
			viewContext["Hostname"] = t.hostname
		}
	}

	return t.templates.ExecuteTemplate(w, name, data)
}

// gorm's Scan takes the statement to log from a package-level recorder, whose
// filter keeps bound values unless it is replaced. It is set once, here, because
// it is shared by every gorm connection in the process.
func init() {
	gormlogger.RecorderParamsFilter = func(_ context.Context, sql string, _ ...any) (string, []any) {
		return sql, nil
	}
}

// NewGormLogger returns a gorm logger that emits through the given slog logger,
// so database logs are structured like the rest of the server's output. It
// logs failed queries and queries slower than db.SlowQuery, of which only the first
// few of each minute have a line of their own: see slowLogHandler. Record not found is
// left to callers, which treat it as an ordinary result. SQL is logged with
// placeholders, never bound values: those can be DIDs, emails, tokens or codes.
//
// A query that a stop of the server cut off is no failure: see stopLogHandler.
//
// Scan logs through a recorder of gorm's own, which ignores the logger's
// ParameterizedQueries. See init.
func NewGormLogger(logger *slog.Logger) gormlogger.Interface {
	logger = slog.New(slowLogHandler{stopLogHandler{logger.With("component", "gorm").Handler()}, &slowStatements{}})
	return gormlogger.NewSlogLogger(logger, gormlogger.Config{
		SlowThreshold:             db.SlowQuery,
		LogLevel:                  gormlogger.Warn,
		IgnoreRecordNotFoundError: true,
		ParameterizedQueries:      true,
	})
}

func New(args *Args) (*Server, error) {
	if args.Logger == nil {
		args.Logger = slog.Default()
	}

	logger := args.Logger.With("name", "New")

	if args.BlobUploadLimit < 0 {
		return nil, fmt.Errorf("blob upload limit must not be negative")
	}
	if args.BlobUploadLimit == 0 {
		args.BlobUploadLimit = DefaultBlobUploadLimit
	}

	handleDomains, err := handleDomainsFor(args.Hostname, args.HandleDomains)
	if err != nil {
		return nil, err
	}

	if args.Addr == "" {
		return nil, fmt.Errorf("addr must be set")
	}

	if _, _, err := parseListenAddr(args.Addr); err != nil {
		return nil, fmt.Errorf("invalid addr: %w", err)
	}

	switch args.SpacesMigration.State {
	case "":
		args.SpacesMigration.State = spacesMigrationEnabled
	case spacesMigrationEnabled, "disabled", spacesMigrationComplete:
	default:
		return nil, fmt.Errorf("spaces migration must be enabled, disabled or complete, not %q", args.SpacesMigration.State)
	}

	if args.DbName == "" {
		return nil, fmt.Errorf("db name must be set")
	}

	if args.Did == "" {
		return nil, fmt.Errorf("cocoon did must be set")
	}

	if args.ContactEmail == "" {
		return nil, fmt.Errorf("cocoon contact email is required")
	}

	if _, err := atmos.ParseDID(args.Did); err != nil {
		return nil, fmt.Errorf("error parsing cocoon did: %w", err)
	}

	if args.Hostname == "" {
		return nil, fmt.Errorf("cocoon hostname must be set")
	}

	if args.AdminPassword == "" {
		return nil, fmt.Errorf("admin password must be set")
	}

	if args.SessionSecret == "" {
		panic("SESSION SECRET WAS NOT SET. THIS IS REQUIRED. ")
	}

	if p := args.AppViewCDNPattern; p != "" && strings.Count(p, "%s") != 3 {
		return nil, fmt.Errorf("appview cdn url pattern %q must have %%s three times", p)
	}

	plcURL, err := identity.NormalizePlcURL(args.PlcURL)
	if err != nil {
		return nil, err
	}
	if plcURL != identity.DefaultPlcURL {
		logger.Warn("using non-default plc directory", "plc_url", plcURL)
	}

	e := echo.New()
	// Take the client IP from X-Forwarded-For only when the request came
	// through a proxy on a loopback, link-local or private address, or on a
	// Unix socket. Without an extractor echo believes those headers from
	// anyone, and IP-keyed limits could be dodged by sending a new one each
	// time.
	clientIP := newClientIPExtractor(args.Logger.With("component", "client-ip"))
	e.IPExtractor = clientIP.extract
	e.Pre(clientIP.countMissing)

	e.Pre(removeTrailingSlash)
	e.Logger = newEchoLogger(args.Logger, e.Logger)
	e.Pre(newRequestLogger(args.Logger))
	store := sessions.NewCookieStore([]byte(args.SessionSecret))
	// Every decoded session inherits these defaults, including flash-only saves.
	store.MaxAge(int(AccountSessionMaxAge.Seconds()))
	store.Options.HttpOnly = true
	store.Options.SameSite = http.SameSiteLaxMode
	store.Options.Secure = args.Version != "dev"
	e.Use(browserSecurityHeaders)
	e.Use(echo_session.Middleware(store))
	e.Use(newHTTPMetricsMiddleware(args.Hostname, nil))
	e.Use(cors)
	e.Use(compress)
	e.Use(clientClosedRequest) // after compress, which answers errors

	vdtor := validator.New()
	vdtor.RegisterValidation("atproto-handle", func(fl validator.FieldLevel) bool {
		if _, err := atmos.ParseHandle(fl.Field().String()); err != nil {
			return false
		}
		return true
	})
	vdtor.RegisterValidation("atproto-did", func(fl validator.FieldLevel) bool {
		if _, err := atmos.ParseDID(fl.Field().String()); err != nil {
			return false
		}
		return true
	})
	vdtor.RegisterValidation("atproto-rkey", func(fl validator.FieldLevel) bool {
		if _, err := atmos.ParseRecordKey(fl.Field().String()); err != nil {
			return false
		}
		return true
	})
	vdtor.RegisterValidation("atproto-nsid", func(fl validator.FieldLevel) bool {
		if _, err := atmos.ParseNSID(fl.Field().String()); err != nil {
			return false
		}
		return true
	})

	e.Validator = &CustomValidator{validator: vdtor}

	httpd := newHTTPServer(args.Addr, e)

	dbType := args.DbType
	if dbType == "" {
		dbType = "sqlite"
	}

	var gdb *gorm.DB
	switch dbType {
	case "postgres":
		if args.DatabaseURL == "" {
			return nil, fmt.Errorf("database-url must be set when using postgres")
		}
		gdb, err = gorm.Open(postgres.Open(args.DatabaseURL), &gorm.Config{Logger: NewGormLogger(args.Logger)})
		if err != nil {
			return nil, fmt.Errorf("failed to connect to postgres: %w", err)
		}
		if err := db.CheckNeeds(gdb); err != nil {
			return nil, err
		}
		logger.Info("connected to PostgreSQL database")
	default:
		gdb, err = gorm.Open(SQLiteDialector(args.DbName, args.SqliteSyncFull), &gorm.Config{Logger: NewGormLogger(args.Logger)})
		if err != nil {
			return nil, fmt.Errorf("failed to open sqlite database: %w", err)
		}
		if err := db.CheckNeeds(gdb); err != nil {
			return nil, err
		}
		gdb.Exec("PRAGMA journal_mode=WAL")
		sqlDB, err := gdb.DB()
		if err != nil {
			return nil, fmt.Errorf("failed to get sqlite connection pool: %w", err)
		}
		configureSQLitePool(sqlDB)

		logger.Info("connected to SQLite database", "path", args.DbName, "fdatasync", db.Fdatasync)
		logWALWriter(args.Logger, sqliteread.WALWriter())
		if !sqliteread.CacheSet() {
			args.Logger.Debug("SQLite searches all pages that it holds in memory at each commit, as it doesn't take the cache that avoids it: that works too, but takes more of the CPU while the database file is smaller than 1 GB")
		}
	}
	dbw := db.NewDB(gdb)

	rkbytes, err := os.ReadFile(args.RotationKeyPath)
	if err != nil {
		return nil, err
	}

	h := outbound.NewRobustClient(outbound.ServicePLC, outbound.TrustHosts(plcURL))

	plcClient, err := plc.NewClient(&plc.ClientArgs{
		H:           h,
		Service:     plcURL,
		PdsHostname: args.Hostname,
		RotationKey: rkbytes,
	})
	if err != nil {
		return nil, err
	}

	jwkbytes, err := os.ReadFile(args.JwkPath)
	if err != nil {
		return nil, err
	}

	key, err := helpers.ParseJWKFromBytes(jwkbytes)
	if err != nil {
		return nil, err
	}

	var pkey ecdsa.PrivateKey
	if err := key.Raw(&pkey); err != nil {
		return nil, err
	}

	publicJwk, publicKid, err := derivePublicJWK(&pkey, key.KeyID())
	if err != nil {
		return nil, err
	}
	mac, err := newSessionMAC(&pkey)
	if err != nil {
		return nil, err
	}

	// OAuth client IDs are URLs chosen by the client, so no host is trusted.
	oauthCli := outbound.WrapClient(helpers.NewSafeFetchClient(), outbound.ServiceOAuthClientMetadata)

	evtPersister, err := NewDbPersister(gdb, 72*time.Hour)
	if err != nil {
		return nil, fmt.Errorf("failed to create event persister: %w", err)
	}

	s := &Server{
		mapDatabase:    !args.SqliteNoMmap,
		http:           h,
		httpd:          httpd,
		echo:           e,
		logger:         args.Logger,
		db:             dbw,
		plcClient:      plcClient,
		privateKey:     &pkey,
		publicJwk:      publicJwk,
		publicKid:      publicKid,
		sessionMAC:     mac,
		sessionSigs:    sigmemo.New(sessionSignatureMemory),
		refreshSigs:    sigmemo.New(refreshSignatureMemory),
		credentialSigs: sigmemo.New(credentialSignatureMemory),
		requestSigs:    sigmemo.New(requestSignatureMemory),
		config: &config{
			Version:           args.Version,
			Did:               args.Did,
			Hostname:          args.Hostname,
			HandleDomains:     handleDomains,
			ContactEmail:      args.ContactEmail,
			EnforcePeering:    false,
			Relays:            args.Relays,
			AdminPassword:     args.AdminPassword,
			RequireInvite:     args.RequireInvite,
			BlobUploadLimit:   args.BlobUploadLimit,
			AgentPrincipals:   args.AgentPrincipals,
			AgentsPerHour:     args.AgentsPerHour,
			SpacesMigration:   args.SpacesMigration,
			SmtpName:          args.SmtpName,
			SmtpEmail:         args.SmtpEmail,
			SessionCookieKey:  args.SessionCookieKey,
			SessionHS256:      args.SessionHS256,
			BlockstoreVariant: args.BlockstoreVariant,
			FallbackProxy:     args.FallbackProxy,
			ModProxy:          args.ModProxy,
			ReportProxy:       cmp.Or(args.ReportProxy, args.ModProxy),
			AppViewCDNPattern: args.AppViewCDNPattern,
		},
		evtman:        firehose.NewEventManager(evtPersister),
		evtpersister:  evtPersister,
		passport:      identity.NewPassport(nil, identity.NewMemCache(10_000, args.FallbackProxy, args.ModProxy, args.ReportProxy), identity.WithPlcURL(plcURL)),
		scopeResolver: scopes.NewLexiconResolverWithPLCURL(plcURL),

		dbName:   args.DbName,
		dbType:   dbType,
		s3Config: args.S3Config,

		proxyHTTPClient: defaultProxyHTTPClient,

		oauthProvider: provider.NewProvider(provider.Args{
			Hostname: args.Hostname,
			ClientManagerArgs: client.ManagerArgs{
				Cli:    oauthCli,
				Logger: args.Logger.With("component", "oauth-client-manager"),
			},
			DpopManagerArgs: dpop.ManagerArgs{
				Logger:      args.Logger.With("component", "dpop-manager"),
				Hostname:    args.Hostname,
				ProofMemory: proofMemory(db.MemoryRoom()),
			},
		}),
		spacesMigration:   newSpacesMigrationPublisher(args.SpacesMigration),
		spaceWriteLimiter: spaceWriteLimiter{enabled: args.SpaceWriteLimits},
	}

	// Like the reference PDS, which notifies its crawlers whenever it
	// sequences events.
	evtPersister.AfterPersist = func() { s.notifyRelays(crawlTriggerRepoEvent) }

	s.loadTemplates()

	s.repoman = NewRepoMan(s) // TODO: this is way too lazy, stop it
	lexicons := s.scopeResolver.(*scopes.LexiconResolver)
	lexicons.SetLocalLexiconReader(s.readLocalLexicon)
	lexicons.SetStore(lexiconStore{s})

	// TODO: should validate these args
	if args.SmtpUser == "" || args.SmtpPass == "" || args.SmtpHost == "" || args.SmtpPort == "" || args.SmtpEmail == "" || args.SmtpName == "" {
		args.Logger.Warn("not enough smtp args were provided. mailing will not work for your server.")
	} else {
		s.smtpAddr = args.SmtpHost + ":" + args.SmtpPort
		s.smtpAuth = smtp.PlainAuth("", args.SmtpUser, args.SmtpPass, args.SmtpHost)
	}

	yc, err := newYubiCloudFromConfig(args.YubicoClientID, args.YubicoAPIKey)
	if err != nil {
		return nil, err
	}
	s.yubiCloud = yc
	if yc == nil {
		args.Logger.Info("no yubico api key configured; yubikeys must be programmed with a secret to be added")
	}

	return s, nil
}

// handleMethod registers an XRPC method. Its lexicon says whether it is a GET or
// a POST and what its parameters are. The order of checks is the reference's:
// parameters, auth, the size of the body, the rate limit, the handler.
func (s *Server) handleMethod(nsid string, h echo.HandlerFunc, auth ...echo.MiddlewareFunc) {
	s.limitedAfterAuth["/xrpc/"+nsid] = true
	xrpc.Handle(s.echo, nsid, limitBody(s.limitMethod(nsid, h)), auth...)
}

// forWebsockets serves a subscription. In the reference one isn't an HTTP route
// at all, so other requests for it go where those for an unknown method go.
func forWebsockets(h, others echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		if e.IsWebSocket() {
			return h(e)
		}
		return others(e)
	}
}

func (s *Server) addRoutes() {
	// Registered here, rather than in New, so tests that build their own echo
	// with addRoutes get the same limits and errors as production.
	s.echo.HTTPErrorHandler = xrpc.ErrorHandler
	s.echo.JSONSerializer = xrpc.JSONSerializer{}
	s.limitedAfterAuth = map[string]bool{}
	s.echo.Use(s.requestBodyLimit)
	s.echo.Use(s.logAdminUse)

	// static
	if s.config.Version == "dev" {
		s.echo.Static("/static", "server/static")
	} else {
		s.echo.GET("/static/*", echo.WrapHandler(http.FileServer(http.FS(staticFS))))
	}

	// random stuff
	s.echo.GET("/", s.handleRoot)
	s.echo.GET("/xrpc/_health", s.handleHealth)
	s.echo.GET("/.well-known/did.json", s.handleWellKnown)
	s.echo.GET("/.well-known/atproto-did", s.handleAtprotoDid)
	s.echo.GET("/tls-check", s.handleTLSCheck)
	s.echo.GET("/.well-known/oauth-protected-resource", s.handleOauthProtectedResource)
	s.echo.GET("/.well-known/oauth-authorization-server", s.handleOauthAuthorizationServer)
	s.echo.GET("/robots.txt", s.handleRobots)

	method := s.handleMethod
	session := []echo.MiddlewareFunc{s.handleLegacySessionMiddleware, s.handleOauthSessionMiddleware}
	// what the server does with a request for a method it doesn't have
	proxy := s.handleLegacySessionMiddleware(s.handleOauthSessionMiddleware(s.handleProxy))

	// public
	method("com.atproto.identity.resolveHandle", s.handleResolveHandle)
	method("com.atproto.server.createAccount", s.handleCreateAccount)
	method("com.atproto.server.createSession", s.handleCreateSession)
	method("com.atproto.server.describeServer", s.handleDescribeServer)
	method("com.atproto.server.reserveSigningKey", s.handleServerReserveSigningKey)
	method("com.atproto.server.reserveKemKey", s.handleServerReserveKemKey)

	method("com.atproto.repo.describeRepo", s.handleDescribeRepo, s.handleRepoReadMiddleware)
	method("com.atproto.sync.listRepos", s.handleListRepos)
	method("com.atproto.repo.listRecords", s.handleListRecords, s.handleRepoReadMiddleware)
	method("com.atproto.repo.getRecord", s.handleRepoGetRecord, s.handleRepoReadMiddleware)
	method("com.atproto.sync.getRecord", s.handleSyncGetRecord, s.handleRepoReadMiddleware)
	method("com.atproto.sync.getBlocks", s.handleGetBlocks, s.handleRepoReadMiddleware)
	method("com.atproto.sync.getLatestCommit", s.handleSyncGetLatestCommit, s.handleRepoReadMiddleware)
	method("com.atproto.sync.getRepoStatus", s.handleSyncGetRepoStatus)
	method("com.atproto.sync.getRepo", s.handleSyncGetRepo, s.handleRepoReadMiddleware)
	method("com.atproto.sync.getHead", s.handleSyncGetHead, s.handleRepoReadMiddleware)
	method("com.atproto.sync.getCheckout", s.handleSyncGetCheckout, s.handleRepoReadMiddleware)
	method("com.atproto.sync.subscribeRepos", forWebsockets(s.handleSyncSubscribeRepos, proxy))
	method("com.atproto.sync.listBlobs", s.handleSyncListBlobs, s.handleRepoReadMiddleware)
	method("com.atproto.sync.getBlob", s.handleSyncGetBlob, s.handleRepoReadMiddleware)

	// account
	s.echo.GET("/account", s.handleAccount)
	s.echo.POST("/account/revoke", s.handleAccountRevoke)
	s.echo.POST("/account/switch", s.handleAccountSwitchPost)
	s.echo.GET("/account/signin", s.handleAccountSigninGet)
	s.echo.POST("/account/signin", s.handleAccountSigninPost, s.requireSameOrigin)
	s.echo.GET("/account/signin/verify", s.handleAccountSigninVerifyGet)
	s.echo.POST("/account/signin/verify", s.handleAccountSigninVerifyPost, s.requireSameOrigin)
	s.echo.POST("/account/signout", s.handleAccountSignout)
	s.echo.GET("/account/2fa", s.handleAccountTwoFactor)
	s.echo.GET("/account/2fa/totp", s.handleAccountTwoFactorTOTPGet)
	s.echo.POST("/account/2fa/totp", s.handleAccountTwoFactorTOTPPost, s.requireSameOrigin)
	s.echo.GET("/account/2fa/yubikey", s.handleAccountTwoFactorYubiKeyGet)
	s.echo.POST("/account/2fa/yubikey", s.handleAccountTwoFactorYubiKeyPost, s.requireSameOrigin)
	s.echo.POST("/account/2fa/email-code", s.handleAccountTwoFactorEmailCode, s.requireSameOrigin)
	s.echo.POST("/account/2fa/remove", s.handleAccountTwoFactorRemove, s.requireSameOrigin)
	s.echo.POST("/account/2fa/backup-codes", s.handleAccountTwoFactorBackupCodes, s.requireSameOrigin)

	// oauth account
	s.echo.GET("/oauth/jwks", s.handleOauthJwks)
	s.echo.GET("/oauth/authorize", s.handleOauthAuthorizeGet)
	s.echo.POST("/oauth/authorize", s.handleOauthAuthorizePost)

	// oauth authorization
	s.echo.POST("/oauth/par", s.handleOauthPar, s.parRateLimit, s.limitClientFetches, s.oauthProvider.BaseMiddleware)
	s.echo.POST("/oauth/token", s.handleOauthToken, s.limitClientFetches, s.oauthProvider.BaseMiddleware)
	s.echo.POST("/oauth/revoke", s.handleOauthRevoke, s.limitClientFetches, s.oauthProvider.BaseMiddleware)

	// authed
	method("com.atproto.server.getSession", s.handleGetSession, session...)
	method("com.atproto.server.refreshSession", s.handleRefreshSession, session...)
	method("com.atproto.server.deleteSession", s.handleDeleteSession, session...)
	method("com.atproto.server.createAppPassword", s.handleCreateAppPassword, session...)
	method("com.atproto.server.listAppPasswords", s.handleListAppPasswords, session...)
	method("com.atproto.server.revokeAppPassword", s.handleRevokeAppPassword, session...)
	method("com.atproto.identity.getRecommendedDidCredentials", s.handleGetRecommendedDidCredentials, session...)
	method("com.atproto.identity.updateHandle", s.handleIdentityUpdateHandle, session...)
	method("com.atproto.identity.requestPlcOperationSignature", s.handleIdentityRequestPlcOperationSignature, session...)
	method("com.atproto.identity.signPlcOperation", s.handleSignPlcOperation, session...)
	method("com.atproto.identity.submitPlcOperation", s.handleSubmitPlcOperation, session...)
	method("com.atproto.server.confirmEmail", s.handleServerConfirmEmail, session...)
	method("com.atproto.server.requestEmailConfirmation", s.handleServerRequestEmailConfirmation, session...)
	method("com.atproto.server.requestPasswordReset", s.handleServerRequestPasswordReset) // AUTH NOT REQUIRED FOR THIS ONE
	method("com.atproto.server.requestEmailUpdate", s.handleServerRequestEmailUpdate, session...)
	method("com.atproto.server.resetPassword", s.handleServerResetPassword)
	method("com.atproto.server.updateEmail", s.handleServerUpdateEmail, session...)
	s.echo.GET("/xrpc/com.atproto.server.getServiceAuth", s.handleServerGetServiceAuth,
		append([]echo.MiddlewareFunc{wholeServiceAuthExp, xrpc.CheckParams(lexicon.MethodFor("com.atproto.server.getServiceAuth"))}, session...)...)
	method("com.atproto.server.checkAccountStatus", s.handleServerCheckAccountStatus, session...)
	method("com.atproto.server.deactivateAccount", s.handleServerDeactivateAccount, session...)
	method("com.atproto.server.activateAccount", s.handleServerActivateAccount, session...)
	method("com.atproto.server.requestAccountDelete", s.handleServerRequestAccountDelete, session...)
	method("com.atproto.temp.checkSignupQueue", s.handleTempCheckSignupQueue, session...)
	method("com.atproto.server.getAccountInviteCodes", s.handleServerGetAccountInviteCodes, session...)
	method("com.atproto.server.deleteAccount", s.handleServerDeleteAccount)

	// repo
	method("com.atproto.repo.listMissingBlobs", s.handleListMissingBlobs, session...)
	method("com.atproto.repo.createRecord", s.handleCreateRecord, session...)
	method("com.atproto.repo.putRecord", s.handlePutRecord, session...)
	method(createAgentNSID, s.handleCreateAgentXrpc, session...)
	method("com.atproto.repo.deleteRecord", s.handleDeleteRecord, session...)
	method("com.atproto.repo.applyWrites", s.handleApplyWrites, session...)
	method("com.atproto.repo.uploadBlob", s.handleRepoUploadBlob, session...)
	method("com.atproto.repo.importRepo", s.handleRepoImportRepo, session...)

	// stupid silly endpoints
	method("app.bsky.actor.getPreferences", s.handleActorGetPreferences, session...)
	method("app.bsky.actor.putPreferences", s.handleActorPutPreferences, session...)
	method("app.bsky.notification.registerPush", s.handlePushRegistration, session...)
	method("app.bsky.notification.unregisterPush", s.handlePushRegistration, session...)
	method("app.bsky.feed.getFeed", s.handleProxyBskyFeedGetFeed, session...)
	for nsid, rule := range readAfterWrites {
		if !rule.brackets {
			method(nsid, s.handleReadAfterWrite, session...)
			continue
		}
		// As method does, but with bracketParams before anything else.
		s.echo.GET("/xrpc/"+nsid, s.handleReadAfterWrite, append(append([]echo.MiddlewareFunc{
			bracketParams, xrpc.CheckParams(lexicon.MethodFor(nsid)),
		}, session...), refuseBody)...)
	}
	// The reference has no lexicon for this one.
	xrpc.HandleMethod(s.echo, &lexicon.Method{NSID: "app.bsky.ageassurance.getState"}, s.handleAgeAssurance, session...)
	// admin routes
	method("com.atproto.server.createInviteCode", s.handleCreateInviteCode, s.handleAdminMiddleware)
	method("com.atproto.server.createInviteCodes", s.handleCreateInviteCodes, s.handleAdminMiddleware)
	method("com.atproto.admin.getAccountInfo", s.handleAdminGetAccountInfo, s.handleModeratorMiddleware)
	method("com.atproto.admin.getAccountInfos", s.handleAdminGetAccountInfos, s.handleModeratorMiddleware)
	method("com.atproto.admin.deleteAccount", s.handleAdminDeleteAccount, s.handleAdminMiddleware)
	method("com.atproto.admin.updateAccountEmail", s.handleAdminUpdateAccountEmail, s.handleAdminMiddleware)
	method("com.atproto.admin.updateAccountHandle", s.handleAdminUpdateAccountHandle, s.handleAdminMiddleware)
	method("com.atproto.admin.updateAccountPassword", s.handleAdminUpdateAccountPassword, s.handleAdminMiddleware)
	method("com.atproto.admin.sendEmail", s.handleAdminSendEmail, s.handleModeratorMiddleware)
	method("com.atproto.admin.getInviteCodes", s.handleAdminGetInviteCodes, s.handleModeratorMiddleware)
	method("com.atproto.admin.disableInviteCodes", s.handleAdminDisableInviteCodes, s.handleModeratorMiddleware)
	method("com.atproto.admin.disableAccountInvites", s.handleAdminDisableAccountInvites, s.handleModeratorMiddleware)
	method("com.atproto.admin.enableAccountInvites", s.handleAdminEnableAccountInvites, s.handleModeratorMiddleware)
	method("com.atproto.admin.getSubjectStatus", s.handleAdminGetSubjectStatus, s.handleModeratorMiddleware)
	method("com.atproto.admin.updateSubjectStatus", s.handleAdminUpdateSubjectStatus, s.handleModeratorMiddleware)

	s.addSpaceRoutes()

	// are there any routes that we should be allowing without auth? i dont think so but idk
	s.echo.GET(proxyRoute, proxy)
	s.echo.POST(proxyRoute, proxy)

	xrpc.CompleteRoutes(s.echo)
}

// Migrate runs the database migrations Serve applies at startup, so offline
// commands (like create-agent) operate on an up-to-date schema. It leaves
// sessions alone: copying them is for Serve only (see migrateSessions). The space
// tables are migrated even if the main migration fails, as Serve always has.
// Cancelling ctx interrupts the running statement and stops the rest.
func (s *Server) Migrate(ctx context.Context) error {
	gdb := s.db.Client().WithContext(ctx)
	var errs []error
	if err := gdb.AutoMigrate(
		&models.Actor{},
		&models.Repo{},
		&models.PendingSignup{},
		&models.AccountDeletion{},
		&models.UnfinishedImport{},
		&models.Lexicon{},
		&models.InviteCode{},
		&models.InviteCodeUse{},
		&models.Takedown{},
		&models.Session{},
		&models.SessionRefreshToken{},
		&models.AppPassword{},
		&models.Token{},
		&models.RefreshToken{},
		&models.Block{},
		&models.RecentBlocks{},
		&models.RepeatedRecord{},
		&models.Record{},
		&models.PublicBlobRef{},
		&models.PublicBlobIndex{},
		&models.Blob{},
		&models.BlobPart{},
		&models.ReservedKey{},
		&models.TwoFactorCredential{},
		&models.TwoFactorBackupCode{},
		&provider.OauthToken{},
		&provider.OauthUsedRefreshToken{},
		&provider.OauthAuthorizationRequest{},
	); err != nil {
		errs = append(errs, fmt.Errorf("migration failed: %w", err))
	}
	// A stopped server migrates nothing more: probes on a cancelled context
	// fail, and a failed probe can read as "table absent".
	if ctx.Err() != nil {
		return errors.Join(append(errs, ctx.Err())...)
	}
	if err := dropUnusedIndexes(gdb); err != nil {
		errs = append(errs, fmt.Errorf("dropping unused indexes failed: %w", err))
	}
	if err := dropReplacedIndexes(gdb); err != nil {
		errs = append(errs, fmt.Errorf("dropping replaced indexes failed: %w", err))
	}
	if err := migrateBacklinks(gdb, s.logger); err != nil {
		errs = append(errs, fmt.Errorf("indexing backlinks failed: %w", err))
	}
	if err := indexUncheckedRepos(gdb, s.logger); err != nil {
		errs = append(errs, fmt.Errorf("listing the repos that are unchecked: %w", err))
	}
	if err := gdb.Exec("CREATE INDEX IF NOT EXISTS idx_repos_outdated ON repos (created_at, did) WHERE " + outdatedAccount).Error; err != nil {
		errs = append(errs, fmt.Errorf("listing the accounts stored by older versions: %w", err))
	}
	if err := normalizeStoredEmails(gdb, s.logger); err != nil {
		errs = append(errs, fmt.Errorf("email normalization failed: %w", err))
	}
	if err := gdb.Exec(dateDeactivationsQuery, time.Now().UTC()).Error; err != nil {
		errs = append(errs, fmt.Errorf("dating deactivations from before this was recorded: %w", err))
	}
	if err := markAgentRepos(gdb); err != nil {
		errs = append(errs, fmt.Errorf("marking agent accounts failed: %w", err))
	}
	if err := migrateSpaceTables(gdb, s.logger); err != nil {
		errs = append(errs, fmt.Errorf("space table migration failed; spaces will not work: %w", err))
	}
	return errors.Join(errs...)
}

// outdatedAccount is what the migrations of accounts look for. A partial index
// with this condition keeps a start from reading every account to find, as a
// rule, none. It is used only by statements that repeat all of it.
const (
	outdatedAccount = "(" + mixedCaseEmail + " OR " + undatedDeactivation + " OR " + unmarkedAgent + ")"

	mixedCaseEmail      = "(email <> lower(email))"
	undatedDeactivation = "(deactivated AND deactivated_at IS NULL)"
	unmarkedAgent       = "(NOT agent AND lower(email) LIKE '%@" + agentEmailDomain + "')"

	mixedCaseEmailsQuery   = "SELECT did, email FROM repos WHERE " + outdatedAccount + " AND " + mixedCaseEmail + " ORDER BY created_at, did"
	dateDeactivationsQuery = "UPDATE repos SET deactivated_at = ? WHERE " + outdatedAccount + " AND " + undatedDeactivation
	markAgentsQuery        = "UPDATE repos SET agent = true WHERE " + outdatedAccount + " AND " + unmarkedAgent
)

// unusedIndexes are indexes older versions created, and create again when they
// are started in between. Each one only made every write update one more B-tree.
var unusedIndexes = []struct {
	model any
	names []string
}{
	// No query filters or sorts records by created_at, and the primary key (did,
	// nsid, rkey) already serves lookups by (did, nsid).
	{&models.Record{}, []string{"idx_records_created_at", "idx_record_did_created_at", "idx_record_did_nsid"}},
	// No query looks for the requests of a client, or for deleted ones.
	{&provider.OauthAuthorizationRequest{}, []string{"idx_oauth_authorization_requests_client_id", "idx_oauth_authorization_requests_deleted_at"}},
	// The same goes for sessions, and the cleanup looks at when they were made and refreshed.
	{&provider.OauthToken{}, []string{"idx_oauth_tokens_client_id", "idx_oauth_tokens_deleted_at", "idx_oauth_tokens_expires_at"}},
}

// dropUnusedIndexes drops unusedIndexes where they exist.
func dropUnusedIndexes(gdb *gorm.DB) error {
	m := gdb.Migrator()
	for _, i := range unusedIndexes {
		for _, name := range i.names {
			if !m.HasIndex(i.model, name) {
				continue
			}
			if err := m.DropIndex(i.model, name); err != nil {
				return fmt.Errorf("dropping %s: %w", name, err)
			}
		}
	}
	return nil
}

// replacedIndexes are indexes older versions created on an account's sessions.
// The one that takes the place of each starts with the same column.
var replacedIndexes = []struct {
	model    any
	name, by string
}{
	{&models.Session{}, "idx_sessions_did", "idx_sessions_did_app_password"},
	{&models.SessionRefreshToken{}, "idx_session_refresh_tokens_did", "idx_session_refresh_tokens_did_session"},
	{&models.SessionRefreshToken{}, "idx_session_refresh_tokens_expires_at", "idx_session_refresh_tokens_used"},
}

// dropReplacedIndexes drops replacedIndexes where the new one exists.
func dropReplacedIndexes(gdb *gorm.DB) error {
	for _, i := range replacedIndexes {
		if !gdb.Migrator().HasIndex(i.model, i.by) {
			continue
		}
		if err := gdb.Exec("DROP INDEX IF EXISTS " + i.name).Error; err != nil {
			return fmt.Errorf("dropping %s: %w", i.name, err)
		}
	}
	return nil
}

// parseListenAddr resolves addr into the network and address for net.Listen.
// A "unix:" prefix selects a Unix domain socket; everything else is TCP.
func parseListenAddr(addr string) (network, address string, err error) {
	if path, ok := strings.CutPrefix(addr, "unix:"); ok {
		if path == "" {
			return "", "", fmt.Errorf("unix socket path must not be empty")
		}
		return "unix", path, nil
	}

	return "tcp", addr, nil
}

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr: addr,
		// Bodies and responses have limits of their own, which allow for
		// their size.
		Handler:           defaultTransferLimits.handler(handler),
		ReadHeaderTimeout: time.Minute,
		IdleTimeout:       5 * time.Minute,
		// Node's limits, so the reference's: 16 KiB of URL and headers, and 1000
		// headers. Node doesn't count what separates them. Go does, and allows 4096
		// bytes more than this, which is room for the separators of 1000 headers.
		MaxHeaderBytes:      16 << 10,
		MaxHeaderValueCount: 1000,
	}
}

// serveListener binds addr for the HTTP server. TCP listeners explicitly
// disable Multipath TCP: Go 1.24 enabled it by default on Linux, and a GODEBUG
// value in the environment overrides the go.mod default, so the socket is
// opted out here where nothing in the environment can turn it back on.
func serveListener(ctx context.Context, addr string) (net.Listener, error) {
	// ListenAndServe defaulted to :http for an empty address; keep that.
	if addr == "" {
		addr = ":http"
	}

	network, address, err := parseListenAddr(addr)
	if err != nil {
		return nil, err
	}
	if network == "unix" {
		return serveUnixListener(ctx, address)
	}

	var lc net.ListenConfig
	lc.SetMultipathTCP(false)

	return lc.Listen(ctx, network, address)
}

// serveUnixListener binds a Unix domain socket at path. A socket left behind by
// an unclean shutdown cannot be bound again, so stale sockets are removed. An
// existing file that is not a socket is left alone, and a socket another
// process is still listening on is never hijacked.
func serveUnixListener(ctx context.Context, path string) (net.Listener, error) {
	return listenUnix(ctx, path, probeUnixSocket)
}

func probeUnixSocket(path string) error {
	conn, err := net.DialTimeout("unix", path, 100*time.Millisecond)
	if err != nil {
		return err
	}
	return conn.Close()
}

func listenUnix(ctx context.Context, path string, probe func(path string) error) (net.Listener, error) {
	fi, err := os.Lstat(path)
	switch {
	case err == nil && fi.Mode()&os.ModeSocket == 0:
		return nil, fmt.Errorf("unix socket path %q exists and is not a socket", path)
	case err == nil:
		probeErr := probe(path)
		if probeErr == nil {
			return nil, fmt.Errorf("unix socket path %q is already in use", path)
		}
		// Only a refused connection shows nothing is listening. A timeout or
		// a permission error can come from a live listener, whose socket
		// must not be unlinked out from under it.
		if !errors.Is(probeErr, syscall.ECONNREFUSED) && !errors.Is(probeErr, os.ErrNotExist) {
			return nil, fmt.Errorf("unix socket path %q exists and could not be probed: %w", path, probeErr)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("remove stale unix socket %q: %w", path, err)
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("check unix socket path %q: %w", path, err)
	}

	var lc net.ListenConfig
	return lc.Listen(ctx, "unix", path)
}

func (s *Server) Serve(ctx context.Context) error {
	logger := s.logger.With("name", "Serve")
	ctx = untilStop(ctx)
	// The server keeps so little in memory that the garbage collector would run
	// after every few MB of requests. These bytes are never touched and so take no
	// memory, but they count: it lets as much more pile up first. GOMEMLIMIT
	// counts them too, so not with one.
	if debug.SetMemoryLimit(-1) == math.MaxInt64 {
		gcFloor := make([]byte, 16<<20)
		defer runtime.KeepAlive(gcFloor)
	}

	s.addRoutes()

	// Nothing waits for this but the check of the repos.
	preloadCtx, stopPreload := context.WithCancel(ctx)
	listening, preloaded := make(chan struct{}), make(chan struct{})
	var mapped *mappedReads // from then on
	go func() {
		defer close(preloaded)
		mapped = s.preloadAtStart(preloadCtx, logger, listening)
	}()
	defer func() {
		stopPreload()
		<-preloaded
	}()

	logger.Info("migrating...")

	err := s.Migrate(ctx)
	if ctx.Err() != nil {
		var details []any
		if err != nil {
			details = append(details, "error", err)
		}
		logger.Info("startup stopped; migrations will run again on next start", details...)
		return nil
	}
	if err != nil {
		logger.Error("migrations failed", "error", err)
	}
	err = migrateSessions(s.db.Client().WithContext(ctx), time.Now())
	switch {
	case err != nil && ctx.Err() != nil:
		logger.Info("startup stopped; the sessions of an earlier version will be copied on next start")
		return nil
	case errors.Is(err, errSessionsNotCopied):
		logger.Error("migrating sessions failed", "error", err)
	case err != nil:
		// Some may have been ended by that version since.
		return fmt.Errorf("forgetting the sessions of an earlier version: %w", err)
	}
	// Preserve unrelated migration handling, but never serve repos whose blocks
	// may be left out, or an incomplete public blob index for an existing
	// account.
	if err = s.indexOlderWrites(ctx); err != nil {
		err = fmt.Errorf("listing the accounts that an older version wrote to failed: %w", err)
	} else if err = s.closeUnfinishedImports(ctx); err != nil {
		err = fmt.Errorf("looking for unfinished imports failed: %w", err)
	} else if err = s.noteUnfinished(ctx); err != nil {
		err = fmt.Errorf("looking for what older versions don't know of failed: %w", err)
	} else if err = s.migratePublicBlobIndexes(ctx); err != nil {
		err = fmt.Errorf("public blob indexing failed: %w", err)
	} else if err = s.hidePastEvents(ctx); err != nil { // a consumer could come at once
		err = fmt.Errorf("hiding the events of accounts that an older version deleted failed: %w", err)
	}
	if err != nil {
		// Cancellation may roll back a transaction before Commit sees it,
		// producing ErrTxDone rather than the context error.
		if ctx.Err() != nil && (errors.Is(err, ctx.Err()) || errors.Is(err, sql.ErrTxDone)) {
			logger.Info("startup stopped; what an older version wrote will be checked on next start")
			return nil
		}
		return err
	}

	logger.Info("starting cocoon")

	listen := s.listen
	if listen == nil {
		listen = serveListener
	}
	ln, err := listen(ctx, s.httpd.Addr)
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			logger.Info("startup stopped before listening")
			return nil
		}
		return fmt.Errorf("listen on %q: %w", s.httpd.Addr, err)
	}
	logger.Info("listening for HTTP", "network", ln.Addr().Network(), "addr", ln.Addr())
	if _, ok := ln.Addr().(*net.UnixAddr); ok {
		logger.Warn(unixSocketTrustWarning, "addr", ln.Addr())
	}

	serveErr := make(chan error, 1)
	go func() { serveErr <- s.httpd.Serve(ln) }()
	close(listening)

	routinesCtx, stopRoutines := context.WithCancel(ctx)
	var routines sync.WaitGroup
	routines.Go(func() { s.backupRoutine(routinesCtx) })
	routines.Go(func() { s.spacesMigrationRoutine(routinesCtx) })
	routines.Go(func() { s.oauthTokenCleanupRoutine(routinesCtx) })
	routines.Go(func() {
		ticker := time.NewTicker(authorizationRequestCleanupInterval)
		defer ticker.Stop()
		s.authorizationRequestCleanupRoutine(routinesCtx, ticker.C)
	})
	routines.Go(func() { s.accountCleanupRoutine(routinesCtx) })
	routines.Go(func() { s.accountDeletionRoutine(routinesCtx) })
	routines.Go(func() { s.sessionPruneRoutine(routinesCtx) })
	routines.Go(func() { s.evtpersister.broadcastOtherEvents(routinesCtx) })
	routines.Go(func() { s.evtpersister.cleanupRoutine(routinesCtx) })
	routines.Go(func() { s.checkpointRoutine(routinesCtx) })
	routines.Go(func() { s.unpackRoutine(routinesCtx) })
	routines.Go(func() { s.walSyncRoutine(routinesCtx) })
	routines.Go(func() {
		if err := s.evtpersister.dropDidIndex(routinesCtx); err != nil && routinesCtx.Err() == nil {
			logger.Error("dropping the index of events by DID; will try again at the next start", "error", err)
		}
	})
	routines.Go(func() {
		select {
		case <-preloaded:
			s.checkReposRoutine(routinesCtx)
		case <-routinesCtx.Done():
		}
	})
	routines.Go(func() {
		select {
		case <-preloaded:
			mapped.run(routinesCtx)
		case <-routinesCtx.Done():
		}
	})
	s.startSpaceWorkers()

	s.notifyRelays(crawlTriggerStartup)

	var httpErr error
	select {
	case <-ctx.Done():
	case httpErr = <-serveErr:
		// The HTTP server stopped on its own: fail rather than keep running
		// a process that serves nothing.
		logger.Error("http server failed", "network", ln.Addr().Network(), "addr", ln.Addr(), "error", httpErr)
	}

	// Stop the routines even if HTTP failed while the parent context was still
	// live.
	stopRoutines()
	s.imports.stop()
	s.accountDeletions.stop()
	// Drain HTTP and hijacked relay streams within the same budget. Leave the
	// database open for handlers that outlive the deadline.
	drainCtx, cancelDrain := context.WithTimeout(context.Background(), shutdownGracePeriod)
	defer cancelDrain()
	streamsDone := make(chan struct{})
	go func() {
		s.relayStreams.shutdown(drainCtx)
		close(streamsDone)
	}()
	if httpErr == nil {
		if err := s.httpd.Shutdown(drainCtx); err != nil {
			logger.Warn("HTTP drain ended; closing remaining connections", "error", err)
		}
	}
	// Close also unlinks Unix sockets. After the grace period, unfinished
	// requests are disconnected just as they are by the reference PDS.
	if err := s.httpd.Close(); err != nil {
		logger.Error("error closing http server", "error", err)
	}
	// Like the reference PDS's background queue, drain post-commit work.
	s.drainSpaceJobs()
	<-streamsDone
	// SQLite can finish a disk sync after cancellation. Let it release the
	// snapshot and journal before the process exits, even after HTTP drains.
	routines.Wait()
	s.accountDeletions.wait()
	s.sayAtStop()
	if httpErr != nil {
		return fmt.Errorf("http server on %s: %w", ln.Addr(), httpErr)
	}
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("http server failed", "network", ln.Addr().Network(), "addr", ln.Addr(), "error", err)
	}

	logger.Info("shut down")

	return nil
}

// What caused a requestCrawl round, for cocoon_relay_request_crawl_triggers_total.
const (
	crawlTriggerStartup   = "startup"
	crawlTriggerRepoEvent = "repo_event"

	crawlOutcomeRequested = "requested"
	crawlOutcomeThrottled = "throttled"
)

// requestCrawlInterval is the least time between requestCrawl rounds: the
// reference PDS's NOTIFY_THRESHOLD.
const requestCrawlInterval = 20 * time.Minute

// requestCrawlTimeout bounds each relay's request.
const requestCrawlTimeout = 30 * time.Second

// notifyRelays asks the configured relays to crawl this PDS, at most once per
// requestCrawlInterval, as the reference PDS does after sequencing events.
// The round runs in the background, so callers holding the event lock are
// not held up. Like the reference PDS, the interval starts when a round is
// sent, whether or not the relays answered, so a failing relay is asked
// again only in the next window.
func (s *Server) notifyRelays(trigger string) {
	s.requestCrawlMu.Lock()
	due := s.lastRequestCrawl.IsZero() || time.Since(s.lastRequestCrawl) >= requestCrawlInterval
	if due {
		s.lastRequestCrawl = time.Now()
	}
	s.requestCrawlMu.Unlock()
	if !due {
		metrics.RelayRequestCrawlTriggers.WithLabelValues(trigger, crawlOutcomeThrottled).Inc()
		return
	}
	metrics.RelayRequestCrawlTriggers.WithLabelValues(trigger, crawlOutcomeRequested).Inc()
	go s.requestCrawl(context.Background())
}

// requestCrawl asks each configured relay once to crawl this PDS, all at
// once and each with its own timeout, so a relay that hangs does not hold up
// the rest. Like the reference PDS it does not retry: the next round comes
// with later events.
func (s *Server) requestCrawl(ctx context.Context) {
	logger := s.logger.With("component", "request-crawl")
	cli := outbound.WrapClient(&http.Client{Timeout: requestCrawlTimeout}, outbound.ServiceRelay, outbound.TrustHosts(s.config.Relays...))
	var wg sync.WaitGroup
	for _, relay := range s.config.Relays {
		wg.Go(func() {
			logger := logger.With("relay", relay)
			ctx, cancel := context.WithTimeout(ctx, requestCrawlTimeout)
			defer cancel()
			err := xrpcclient.Procedure(ctx, cli, relay, "com.atproto.sync.requestCrawl", map[string]string{
				"hostname": s.config.Hostname,
			}, nil)
			metrics.RelayRequestCrawls.WithLabelValues(outbound.HostLabel(relay), requestCrawlResult(err)).Inc()
			if err != nil {
				logger.Warn("failed to request crawl", "error", err)
			} else {
				logger.Info("crawl requested")
			}
		})
	}
	wg.Wait()
}

// requestCrawlResult is the result label for one relay's requestCrawl:
// success, a status class (or 429), or the outbound error kind.
func requestCrawlResult(err error) string {
	if err == nil {
		return "success"
	}
	var xrpcErr *xrpcclient.Error
	if errors.As(err, &xrpcErr) && xrpcErr.StatusCode != 0 {
		return outbound.StatusResult(xrpcErr.StatusCode)
	}
	return outbound.ErrorResult(err)
}

// sqliteMaxIdleConns is how many SQLite connections the pool keeps open
// between uses. database/sql's default of 2 closes every connection beyond
// the second as soon as it is returned, so under concurrent load each query
// opened a fresh connection and re-ran its PRAGMAs.
const sqliteMaxIdleConns = 64

// sqliteStmtCacheSize is how many prepared statements each SQLite connection
// keeps for reuse.
const sqliteStmtCacheSize = 128

// configureSQLitePool keeps enough idle connections that concurrent requests
// reuse them, and lets ones idle for a while close to free their page caches.
func configureSQLitePool(db *sql.DB) {
	db.SetMaxIdleConns(sqliteMaxIdleConns)
	db.SetConnMaxIdleTime(5 * time.Minute)
}

// sqliteWalAutocheckpoint is the WAL size, in pages, at which a commit
// checkpoints it into the database file. SQLite's default of 1000 pages
// (4 MB) meant a busy PDS checkpointed every few dozen commits, inside the
// commit that crossed the line and while it held the write lock, and copied
// the same hot pages again each time. 10000 pages (40 MB) cut disk writes per
// record write by about 40%.
//
// Where checkpointRoutine runs, that does the work, and slows writers down from
// db.LongWALPages on if it has to. Commits checkpoint only from
// sqliteWalSafetyLimit (400 MB) on: that is for when the routine does not run. Each
// checkpoint in a commit holds up every writer, and on a slow disk for long: one of
// a WAL that had grown under constant load took 107 s on a simulated spinning disk.
//
// With synchronous=FULL the lower limit stays, as each checkpoint is to be short there.
// While checkpointRoutine runs it doesn't leave them to commits either, but lets writers
// wait for them at the same length, unless the disk is fast enough to do them meanwhile.
const (
	sqliteWalAutocheckpoint = 10000
	sqliteWalSafetyLimit    = 100000
)

// checkpointRoutine checkpoints SQLite's WAL outside of commits. If it fails it is
// started again: commits do it until then.
func (s *Server) checkpointRoutine(ctx context.Context) {
	pool, ok := s.db.Client().ConnPool.(*db.SQLitePool)
	if !ok {
		return
	}
	pool.HeldUp = func(held time.Duration, total, copied int) { logHeldUpWrites(s.logger, held, total, copied) }
	for {
		err := pool.KeepCheckpointed(ctx, db.CheckpointPages)
		if ctx.Err() != nil {
			return
		}
		logCheckpointFailure(ctx, s.logger, pool, err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkpointRetry): // from their limit on commits try too, but say nothing
		}
	}
}

// walSyncRoutine has the disk write SQLite's WAL about a second after each write, beside
// the writers, unless every commit does that or writers might have to wait for it. If it
// fails it is started again.
func (s *Server) walSyncRoutine(ctx context.Context) {
	if pool, ok := s.db.Client().ConnPool.(*db.SQLitePool); ok {
		keepWALSynced(ctx, s.logger, pool)
	}
}

type walSyncer interface {
	WALToSync(ctx context.Context) (wal string, beside bool, err error)
	KeepSynced(ctx context.Context, wal string) error
}

func keepWALSynced(ctx context.Context, logger *slog.Logger, pool walSyncer) {
	for said := false; ; {
		wal, beside, err := pool.WALToSync(ctx)
		if err == nil {
			if wal == "" {
				return
			}
			if !said {
				logWALSync(logger, beside)
				said = true
			}
			if !beside {
				return
			}
			err = pool.KeepSynced(ctx, wal)
		}
		if err == nil || ctx.Err() != nil {
			return
		}
		logger.Error("could not have the disk write SQLite's write-ahead log (WAL): until that works, a power loss can take more than the writes of the last second with it. Check the disk's health",
			"error", err, "retryIn", checkpointRetry.String())
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkpointRetry):
		}
	}
}

// logWALSync says what a power loss can cost.
func logWALSync(logger *slog.Logger, beside bool) {
	if beside {
		logger.Info("the disk stores new writes about a second later: a power loss can cost those of about the last second")
		return
	}
	logger.Info("the system decides when the disk stores new writes, on Linux after about half a minute: a power loss can cost those. On ext4 and XFS it would be about a second. On this file system writes might have to wait for that")
}

// logWALWriter says so if there is no VFS that writes the pages of a transaction together.
func logWALWriter(logger *slog.Logger, vfs string) {
	if vfs == "" {
		logger.Info("writing each page to SQLite's write-ahead log (WAL) with system calls of its own, as SQLite doesn't take the layer that puts them together: that works too, but takes more of the CPU")
	}
}

// logHeldUpWrites says why writes are slow.
func logHeldUpWrites(logger *slog.Logger, held time.Duration, total, copied int) {
	logger.Warn("writes had to wait because the disk is slower in copying SQLite's write-ahead log (WAL) into the database file than they fill it, or because a long read, like a backup, keeps it from being copied",
		"waited", held.Round(time.Millisecond).String(), "walPages", total, "notCopiedPages", total-copied)
}

// checkpointRetry is how long checkpointRoutine and walSyncRoutine wait after a failure.
const checkpointRetry = time.Minute

// logCheckpointFailure says what a failed checkpoint means. Writes still succeed,
// so nothing else would tell that the disk is filling up.
func logCheckpointFailure(ctx context.Context, logger *slog.Logger, pool *db.SQLitePool, failure error) {
	attrs := []any{"error", failure, "retryIn", checkpointRetry.String()}
	if size, waiting, err := pool.WALSize(ctx); err != nil {
		attrs = append(attrs, "walSizeError", err)
	} else {
		attrs = append(attrs, "walMB", size/1e6, "notCopiedMB", waiting/1e6)
	}
	logger.Error("could not copy SQLite's write-ahead log (WAL) into the database file: the WAL keeps growing until that works. Check the disk's free space and health", attrs...)
}

// SQLiteDriverName is mattn/go-sqlite3 with cocoon's per-connection setup and
// times in UTC. Everything that opens cocoon's database has to use it.
const SQLiteDriverName = "sqlite3_cocoon"

func init() {
	sql.Register(SQLiteDriverName, &sqliteDriver{SQLiteDriver: sqlite3.SQLiteDriver{
		// Settings the DSN has no parameter for. The hook runs on every
		// connection the pool opens.
		ConnectHook: func(c *sqlite3.SQLiteConn) error {
			full, err := syncsEveryCommit(c)
			if err != nil {
				return err
			}
			limit := sqliteWalSafetyLimit
			if full {
				limit = sqliteWalAutocheckpoint
			}
			_, err = c.Exec("PRAGMA wal_autocheckpoint="+strconv.Itoa(limit), nil)
			return err
		},
	}})
}

// syncsEveryCommit tells if c runs with synchronous=FULL, or with EXTRA.
func syncsEveryCommit(c *sqlite3.SQLiteConn) (bool, error) {
	rows, err := c.Query("PRAGMA synchronous", nil)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	row := make([]driver.Value, 1)
	if err := rows.Next(row); err != nil {
		return false, err
	}
	level, ok := row[0].(int64)
	if !ok {
		return false, fmt.Errorf("PRAGMA synchronous returned %v", row[0])
	}
	return level >= 2, nil
}

// sqliteDriver opens connections that take times in UTC.
//
// SQLite has no type for a time. The driver stores one as text in the zone
// that the time.Time is in, and SQL compares the text. So a time that was
// stored in the server's zone (gorm fills in created_at that way) and compared
// with one in UTC is hours off, unless the server is in UTC. In a zone with
// summer time, even two local times can compare wrongly. Rows that such a
// server stored before keep their text.
type sqliteDriver struct{ sqlite3.SQLiteDriver }

func (d *sqliteDriver) Open(name string) (driver.Conn, error) {
	c, err := d.SQLiteDriver.Open(name)
	if err != nil {
		return nil, err
	}
	return sqliteConn{c.(*sqlite3.SQLiteConn)}, nil
}

type sqliteConn struct{ *sqlite3.SQLiteConn }

// CheckNamedValue converts an argument as database/sql does without it, and
// then a time to UTC. It is asked for the arguments of prepared statements too.
func (sqliteConn) CheckNamedValue(arg *driver.NamedValue) error {
	v, err := driver.DefaultParameterConverter.ConvertValue(arg.Value)
	if t, ok := v.(time.Time); ok {
		v = t.UTC()
	}
	arg.Value = v
	return err
}

// SQLiteDialector opens the database name with the settings cocoon relies on;
// see sqliteDSN. Anything that writes to cocoon's database has to use it.
func SQLiteDialector(name string, syncFull bool) gorm.Dialector {
	pool, err := db.OpenSQLitePool(SQLiteDriverName, sqliteDSN(name, syncFull))
	if err != nil {
		panic(err) // only for a driver that isn't registered
	}
	return sqlite.New(sqlite.Config{Conn: pool})
}

// sqliteDSN adds cocoon's connection settings to the SQLite database name.
// They go in the DSN because the driver applies them to every connection it
// opens; a PRAGMA run through gorm reaches only one pooled connection.
//
//   - Every pooled connection waits for the write lock, and transactions
//     take it up front, so concurrent writers queue instead of failing with
//     "database is locked".
//   - Each connection keeps its most recent prepared statements, so a
//     repeated query skips SQLite's prepare step. The driver resets a
//     statement before caching it and re-prepares it after a schema change.
//   - synchronous is NORMAL, the driver's default and what the reference PDS
//     runs in WAL mode, unless syncFull asks for FULL (the reference PDS's
//     PDS_SQLITE_SYNCHRONOUS_FULL).
//   - The pages of a transaction go to the WAL together: see
//     sqliteread.WALWriter.
func sqliteDSN(name string, syncFull bool) string {
	sync := "NORMAL"
	if syncFull {
		sync = "FULL"
	}
	sep := "?"
	if strings.Contains(name, "?") {
		sep = "&"
	}
	dsn := name + sep + "_busy_timeout=10000&_txlock=immediate&_synchronous=" + sync +
		"&_stmt_cache_size=" + strconv.Itoa(sqliteStmtCacheSize)
	if vfs := sqliteread.WALWriter(); vfs != "" && !strings.Contains(name, "vfs=") {
		dsn += "&vfs=" + vfs
	}
	return dsn
}
