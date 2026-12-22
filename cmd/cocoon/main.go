package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bluesky-social/go-util/pkg/telemetry"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/logging"
	"github.com/haileyok/cocoon/internal/password"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	"github.com/haileyok/cocoon/server"
	"github.com/jcalabro/atmos"
	atcrypto "github.com/jcalabro/atmos/crypto"
	_ "github.com/joho/godotenv/autoload"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/urfave/cli/v2"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

var Version = "dev"

func main() {
	if err := newApp().Run(os.Args); err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
}

func newApp() *cli.App {
	return &cli.App{
		Name:  "cocoon",
		Usage: "An atproto PDS",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "addr",
				Usage:   "TCP listen address, or unix:/path/to/socket for a Unix domain socket",
				Value:   ":8080",
				EnvVars: []string{"COCOON_ADDR"},
			},
			&cli.StringFlag{
				Name:    "db-name",
				Value:   "cocoon.db",
				EnvVars: []string{"COCOON_DB_NAME"},
			},
			&cli.StringFlag{
				Name:    "db-type",
				Value:   "sqlite",
				Usage:   "Database type: sqlite or postgres",
				EnvVars: []string{"COCOON_DB_TYPE"},
			},
			&cli.BoolFlag{
				Name:    "sqlite-synchronous-full",
				Usage:   "Run SQLite with synchronous=FULL (an fsync on every commit) instead of the default NORMAL, as the reference PDS's PDS_SQLITE_SYNCHRONOUS_FULL does. With NORMAL a power loss or OS crash can cost the writes of about the last second on ext4 and XFS, or of two to three seconds under constant full load, and of about half a minute on other file systems; the database is not corrupted either way. With FULL, writers wait now and then while the write-ahead log is copied into the database, for up to 2.5 seconds on a slow disk. On one that proves fast enough that happens in the background.",
				EnvVars: []string{"COCOON_SQLITE_SYNCHRONOUS_FULL"},
			},
			&cli.BoolFlag{
				Name:    "sqlite-mmap",
				Usage:   "Read the SQLite database file through a memory mapping, which takes less of the CPU, if all of it is in memory after the start. The system has to be able to do that (64-bit Linux, and not every file system). The process looks larger then by the part of the file that it has read, though that memory belongs to the system's page cache.",
				EnvVars: []string{"COCOON_SQLITE_MMAP"},
				Value:   true,
			},
			&cli.StringFlag{
				Name:    "database-url",
				Aliases: []string{"db-url"},
				Usage:   "PostgreSQL connection string (required if db-type is postgres)",
				EnvVars: []string{"COCOON_DATABASE_URL", "DATABASE_URL"},
			},
			&cli.StringFlag{
				Name:    "did",
				EnvVars: []string{"COCOON_DID"},
			},
			&cli.StringFlag{
				Name:    "hostname",
				EnvVars: []string{"COCOON_HOSTNAME"},
			},
			&cli.StringSliceFlag{
				Name:    "handle-domains",
				Usage:   "domains that handles on this PDS live under, each starting with a dot (default: .<hostname>)",
				EnvVars: []string{"COCOON_HANDLE_DOMAINS"},
			},
			&cli.StringFlag{
				Name:    "rotation-key-path",
				EnvVars: []string{"COCOON_ROTATION_KEY_PATH"},
			},
			&cli.StringFlag{
				Name:    "jwk-path",
				EnvVars: []string{"COCOON_JWK_PATH"},
			},
			&cli.StringFlag{
				Name:    "contact-email",
				EnvVars: []string{"COCOON_CONTACT_EMAIL"},
			},
			&cli.StringSliceFlag{
				Name:    "relays",
				EnvVars: []string{"COCOON_RELAYS"},
			},
			&cli.StringFlag{
				Name:    "admin-password",
				EnvVars: []string{"COCOON_ADMIN_PASSWORD"},
			},
			&cli.BoolFlag{
				Name:    "require-invite",
				EnvVars: []string{"COCOON_REQUIRE_INVITE"},
				Value:   true,
			},
			&cli.StringSliceFlag{
				Name:    "agent-principals",
				Usage:   "DIDs of accounts here that may create agent accounts (at.hailey.cocoon.createAgent)",
				EnvVars: []string{"COCOON_AGENT_PRINCIPALS"},
			},
			&cli.Int64Flag{
				Name:    "blob-upload-limit",
				Usage:   "maximum bytes per ordinary blob upload (0 uses the default)",
				EnvVars: []string{"COCOON_BLOB_UPLOAD_LIMIT"},
				Value:   server.DefaultBlobUploadLimit,
			},
			&cli.IntFlag{
				Name:    "agents-per-hour",
				Usage:   "how many agent accounts one principal may create an hour",
				EnvVars: []string{"COCOON_AGENTS_PER_HOUR"},
				Value:   120,
			},
			&cli.StringFlag{
				Name:    "spaces-migration",
				Usage:   "publishing of existing accounts' #atproto_kem keys: enabled, disabled or complete",
				EnvVars: []string{"COCOON_SPACES_MIGRATION"},
				Value:   "enabled",
			},
			&cli.DurationFlag{
				Name:    "spaces-migration-publish-interval",
				Usage:   "pause between two accounts' #atproto_kem key publishes",
				EnvVars: []string{"COCOON_SPACES_MIGRATION_PUBLISH_INTERVAL"},
				Value:   4500 * time.Millisecond,
			},
			&cli.DurationFlag{
				Name:    "spaces-migration-jitter-window",
				Usage:   "window the first #atproto_kem key publish starts at random within",
				EnvVars: []string{"COCOON_SPACES_MIGRATION_JITTER_WINDOW"},
				Value:   24 * time.Hour,
			},
			&cli.BoolFlag{
				Name:    "space-write-limits",
				Usage:   "limit each account's space writes to 5,000 points an hour and 35,000 a day (a create costs 3, a put 2, a delete 1)",
				EnvVars: []string{"COCOON_SPACE_WRITE_LIMITS"},
			},
			&cli.StringFlag{
				Name:    "smtp-user",
				EnvVars: []string{"COCOON_SMTP_USER"},
			},
			&cli.StringFlag{
				Name:    "smtp-pass",
				EnvVars: []string{"COCOON_SMTP_PASS"},
			},
			&cli.StringFlag{
				Name:    "smtp-host",
				EnvVars: []string{"COCOON_SMTP_HOST"},
			},
			&cli.StringFlag{
				Name:    "smtp-port",
				EnvVars: []string{"COCOON_SMTP_PORT"},
			},
			&cli.StringFlag{
				Name:    "smtp-email",
				EnvVars: []string{"COCOON_SMTP_EMAIL"},
			},
			&cli.StringFlag{
				Name:    "smtp-name",
				EnvVars: []string{"COCOON_SMTP_NAME"},
			},
			&cli.BoolFlag{
				Name:    "s3-backups-enabled",
				EnvVars: []string{"COCOON_S3_BACKUPS_ENABLED"},
			},
			&cli.BoolFlag{
				Name:    "s3-blobstore-enabled",
				EnvVars: []string{"COCOON_S3_BLOBSTORE_ENABLED"},
			},
			&cli.StringFlag{
				Name:    "s3-region",
				EnvVars: []string{"COCOON_S3_REGION"},
			},
			&cli.StringFlag{
				Name:    "s3-bucket",
				EnvVars: []string{"COCOON_S3_BUCKET"},
			},
			&cli.StringFlag{
				Name:    "s3-endpoint",
				EnvVars: []string{"COCOON_S3_ENDPOINT"},
			},
			&cli.StringFlag{
				Name:    "s3-access-key",
				EnvVars: []string{"COCOON_S3_ACCESS_KEY"},
			},
			&cli.StringFlag{
				Name:    "s3-secret-key",
				EnvVars: []string{"COCOON_S3_SECRET_KEY"},
			},
			&cli.StringFlag{
				Name:    "s3-cdn-url",
				EnvVars: []string{"COCOON_S3_CDN_URL"},
				Usage:   "Base URL for S3 blob redirects. Leave unset to proxy downloads through Cocoon. Keep the bucket private.",
			},
			&cli.StringFlag{
				Name:    "session-secret",
				EnvVars: []string{"COCOON_SESSION_SECRET"},
			},
			&cli.StringFlag{
				Name:    "session-cookie-key",
				EnvVars: []string{"COCOON_SESSION_COOKIE_KEY"},
				Value:   "session",
			},
			&cli.BoolFlag{
				Name:    "session-hs256",
				Usage:   "sign new session tokens with HS256, as the reference PDS does, instead of ES256; both are accepted either way",
				EnvVars: []string{"COCOON_SESSION_HS256"},
			},
			&cli.StringFlag{
				Name:    "blockstore-variant",
				EnvVars: []string{"COCOON_BLOCKSTORE_VARIANT"},
				Value:   "sqlite",
			},
			&cli.StringFlag{
				Name:    "fallback-proxy",
				Usage:   "AppView that requests go to when they name no service, as did#service_id (e.g. did:web:api.bsky.app#bsky_appview)",
				EnvVars: []string{"COCOON_FALLBACK_PROXY"},
			},
			&cli.StringFlag{
				Name:    "mod-proxy",
				Usage:   "moderation service that tools.ozone.* requests go to when they name none, as did#service_id",
				EnvVars: []string{"COCOON_MOD_PROXY"},
			},
			&cli.StringFlag{
				Name:    "report-proxy",
				Usage:   "moderation service that reports go to when they name none, as did#service_id (default: the mod-proxy)",
				EnvVars: []string{"COCOON_REPORT_PROXY"},
			},
			&cli.StringFlag{
				Name:    "appview-cdn-url-pattern",
				Usage:   "where the AppView's CDN has an account's images, with %s for the preset, the DID and the CID",
				EnvVars: []string{"COCOON_APPVIEW_CDN_URL_PATTERN"},
			},
			&cli.StringFlag{
				Name:    "plc-url",
				Usage:   "PLC directory used to create, update, and resolve did:plc identities (e.g. a local PLC directory for testing)",
				EnvVars: []string{"COCOON_PLC_URL"},
				Value:   identity.DefaultPlcURL,
			},
			&cli.StringFlag{
				Name:    "yubico-client-id",
				Usage:   "Yubico API client ID, so YubiKeys can be added by tapping them (see https://upgrade.yubico.com/getapikey/)",
				EnvVars: []string{"COCOON_YUBICO_CLIENT_ID"},
			},
			&cli.StringFlag{
				Name:    "yubico-api-key",
				Usage:   "Yubico API secret key (base64), used with --yubico-client-id",
				EnvVars: []string{"COCOON_YUBICO_API_KEY"},
			},
			telemetry.CLIFlagDebug,
			telemetry.CLIFlagMetricsListenAddress,
		},
		Commands: []*cli.Command{
			runServe,
			runCreateRotationKey,
			runCreatePrivateJwk,
			runCreateInviteCode,
			runResetPassword,
			runRecommitRepos,
			runGcRepos,
			runUnpackRecentBlocks,
			runCreateAgent,
		},
		ErrWriter: os.Stdout,
		Version:   Version,
	}
}

var runServe = &cli.Command{
	Name:  "run",
	Usage: "Start the cocoon PDS",
	Flags: []cli.Flag{
		&cli.StringFlag{
			Name:    "log-level",
			Usage:   "Log level: debug, info, warn, error",
			EnvVars: []string{"COCOON_LOG_LEVEL", "LOG_LEVEL"},
			Value:   "info",
		},
	},
	Action: func(cmd *cli.Context) error {

		logger := newServeLogger(os.Stdout, cmd.String("log-level"), cmd.Bool("debug"))
		slog.SetDefault(logger)
		// From now on no request waits for the log. Whatever ends this function, a panic too,
		// has it written first. A panic elsewhere or a kill can cost the last lines.
		lines := logging.LinesOf(logger)
		lines.Buffer()
		defer lines.Unbuffer()
		telemetry.StartMetrics(cmd)

		s, err := server.New(&server.Args{
			Logger:          logger,
			Addr:            cmd.String("addr"),
			DbName:          cmd.String("db-name"),
			DbType:          cmd.String("db-type"),
			SqliteSyncFull:  cmd.Bool("sqlite-synchronous-full"),
			SqliteNoMmap:    !cmd.Bool("sqlite-mmap"),
			DatabaseURL:     cmd.String("database-url"),
			Did:             cmd.String("did"),
			Hostname:        cmd.String("hostname"),
			HandleDomains:   cmd.StringSlice("handle-domains"),
			RotationKeyPath: cmd.String("rotation-key-path"),
			JwkPath:         cmd.String("jwk-path"),
			ContactEmail:    cmd.String("contact-email"),
			Version:         Version,
			Relays:          cmd.StringSlice("relays"),
			AdminPassword:   cmd.String("admin-password"),
			RequireInvite:   cmd.Bool("require-invite"),
			AgentPrincipals: cmd.StringSlice("agent-principals"),
			AgentsPerHour:   cmd.Int("agents-per-hour"),
			SmtpUser:        cmd.String("smtp-user"),
			SmtpPass:        cmd.String("smtp-pass"),
			SmtpHost:        cmd.String("smtp-host"),
			SmtpPort:        cmd.String("smtp-port"),
			SmtpEmail:       cmd.String("smtp-email"),
			SmtpName:        cmd.String("smtp-name"),
			S3Config: &server.S3Config{
				BackupsEnabled:   cmd.Bool("s3-backups-enabled"),
				BlobstoreEnabled: cmd.Bool("s3-blobstore-enabled"),
				Region:           cmd.String("s3-region"),
				Bucket:           cmd.String("s3-bucket"),
				Endpoint:         cmd.String("s3-endpoint"),
				AccessKey:        cmd.String("s3-access-key"),
				SecretKey:        cmd.String("s3-secret-key"),
				CDNUrl:           cmd.String("s3-cdn-url"),
			},
			SessionSecret:     cmd.String("session-secret"),
			SessionCookieKey:  cmd.String("session-cookie-key"),
			SessionHS256:      cmd.Bool("session-hs256"),
			BlobUploadLimit:   cmd.Int64("blob-upload-limit"),
			BlockstoreVariant: server.MustReturnBlockstoreVariant(cmd.String("blockstore-variant")),
			FallbackProxy:     cmd.String("fallback-proxy"),
			ModProxy:          cmd.String("mod-proxy"),
			ReportProxy:       cmd.String("report-proxy"),
			AppViewCDNPattern: cmd.String("appview-cdn-url-pattern"),
			PlcURL:            cmd.String("plc-url"),
			YubicoClientID:    cmd.String("yubico-client-id"),
			YubicoAPIKey:      cmd.String("yubico-api-key"),
			SpaceWriteLimits:  cmd.Bool("space-write-limits"),
			SpacesMigration: server.SpacesMigrationConfig{
				State:           cmd.String("spaces-migration"),
				PublishInterval: cmd.Duration("spaces-migration-publish-interval"),
				JitterWindow:    cmd.Duration("spaces-migration-jitter-window"),
			},
		})
		if err != nil {
			logger.Error("error creating cocoon", "error", err)
			// Exit without printing the error again as plain text.
			return cli.Exit("", 1)
		}

		ctx, stop := signal.NotifyContext(cmd.Context, os.Interrupt, syscall.SIGTERM)
		defer stop()
		// A second signal can force exit during the drain. Other CLI commands
		// retain their normal first-signal behavior.
		context.AfterFunc(ctx, stop)
		if err := s.Serve(ctx); err != nil {
			logger.Error("error running cocoon", "error", err)
			return cli.Exit("", 1)
		}

		return nil
	},
}

var runCreateRotationKey = &cli.Command{
	Name:  "create-rotation-key",
	Usage: "creates a rotation key for your pds",
	Flags: []cli.Flag{
		&cli.StringFlag{
			Name:     "out",
			Required: true,
			Usage:    "output file for your rotation key",
		},
	},
	Action: func(cmd *cli.Context) error {
		key, err := atcrypto.GenerateK256()
		if err != nil {
			return err
		}

		bytes := key.Bytes()

		if err := os.WriteFile(cmd.String("out"), bytes, 0644); err != nil {
			return err
		}

		return nil
	},
}

var runCreatePrivateJwk = &cli.Command{
	Name:  "create-private-jwk",
	Usage: "creates a private jwk for your pds",
	Flags: []cli.Flag{
		&cli.StringFlag{
			Name:     "out",
			Required: true,
			Usage:    "output file for your jwk",
		},
	},
	Action: func(cmd *cli.Context) error {
		privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}

		key, err := jwk.FromRaw(privKey)
		if err != nil {
			return err
		}

		kid := fmt.Sprintf("%d", time.Now().Unix())

		if err := key.Set(jwk.KeyIDKey, kid); err != nil {
			return err
		}

		b, err := json.Marshal(key)
		if err != nil {
			return err
		}

		if err := os.WriteFile(cmd.String("out"), b, 0644); err != nil {
			return err
		}

		return nil
	},
}

var runCreateInviteCode = &cli.Command{
	Name:  "create-invite-code",
	Usage: "creates an invite code",
	Flags: []cli.Flag{
		&cli.StringFlag{
			Name:  "for",
			Usage: "optional did to assign the invite code to",
		},
		&cli.IntFlag{
			Name:  "uses",
			Usage: "number of times the invite code can be used",
			Value: 1,
		},
	},
	Action: func(cmd *cli.Context) error {
		db, err := newDb(cmd)
		if err != nil {
			return err
		}

		forDid := "admin"
		if cmd.String("for") != "" {
			did, err := atmos.ParseDID(cmd.String("for"))
			if err != nil {
				return err
			}

			forDid = did.String()
		}

		uses := cmd.Int("uses")

		code := fmt.Sprintf("%s-%s", helpers.RandomVarchar(8), helpers.RandomVarchar(8))

		// The server may not have run since this version was installed.
		if err := db.AutoMigrate(&models.InviteCode{}); err != nil {
			return err
		}
		if err := db.Create(&models.InviteCode{Code: code, Did: forDid, RemainingUseCount: uses, CreatedAt: httpclient.FormatISO8601(time.Now())}).Error; err != nil {
			return err
		}

		fmt.Printf("New invite code created with %d uses: %s\n", uses, code)

		return nil
	},
}

var runResetPassword = &cli.Command{
	Name:  "reset-password",
	Usage: "resets a password",
	Flags: []cli.Flag{
		&cli.StringFlag{
			Name:  "did",
			Usage: "did of the user who's password you want to reset",
		},
	},
	Action: func(cmd *cli.Context) error {
		database, err := newDb(cmd)
		if err != nil {
			return err
		}
		conn, err := database.DB()
		if err != nil {
			return err
		}
		defer conn.Close()

		didStr := cmd.String("did")
		did, err := atmos.ParseDID(didStr)
		if err != nil {
			return err
		}

		newPass := fmt.Sprintf("%s-%s", helpers.RandomVarchar(12), helpers.RandomVarchar(12))
		hashed, err := password.Hash(newPass)
		if err != nil {
			return err
		}

		// The server adds these tables when it starts, which after an upgrade
		// it may not have done yet.
		if err := database.AutoMigrate(&models.Session{}, &models.SessionRefreshToken{}); err != nil {
			return err
		}
		if err := db.NewDB(database).ResetPassword(cmd.Context, did.String(), hashed, nil); err != nil {
			return err
		}

		fmt.Fprintf(cmd.App.Writer, "Password for %s has been reset to: %s", did.String(), newPass)

		return nil
	},
}

var runRecommitRepos = &cli.Command{
	Name:  "recommit-repos",
	Usage: "Re-mint valid TID revs for repos with invalid revs and re-announce active repos on the firehose",
	Description: "Re-commits each listed repo so its rev becomes a valid 13-char TID (producing a new head), " +
		"then emits #sync, #identity, and #account events for active repos. Inactive and taken-down repos " +
		"are repaired locally without emitting events.\n\n" +
		"Dry-run by default; pass --confirm to apply. The PDS MUST be stopped while this runs: it doesn't know " +
		"of the repos being changed, and a write to one of them at the same time could be lost.",
	Flags: []cli.Flag{
		&cli.StringSliceFlag{
			Name:     "dids",
			Usage:    "repos to process (repeat the flag or comma-separate)",
			Required: true,
		},
		&cli.BoolFlag{
			Name:  "confirm",
			Usage: "actually apply changes (otherwise dry-run)",
		},
	},
	Action: func(cmd *cli.Context) error {
		dids := cmd.StringSlice("dids")
		if len(dids) == 0 {
			return fmt.Errorf("at least one --dids value is required")
		}
		for _, d := range dids {
			if _, err := atmos.ParseDID(d); err != nil {
				return fmt.Errorf("invalid did %q: %w", d, err)
			}
		}

		gdb, err := newDb(cmd)
		if err != nil {
			return err
		}

		dryRun := !cmd.Bool("confirm")
		if dryRun {
			fmt.Println("DRY RUN — no changes will be made. Re-run with --confirm to apply.")
		} else {
			fmt.Println("APPLYING changes. Ensure the PDS is STOPPED to avoid firehose sequence collisions.")
		}

		logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
		results, err := server.RunRecommitMigration(context.Background(), gdb, server.RecommitOptions{
			Dids:              dids,
			DryRun:            dryRun,
			BlockstoreVariant: cmd.String("blockstore-variant"),
			Logger:            logger,
		})
		if err != nil {
			return err
		}

		var failures int
		for _, r := range results {
			if r.Err != nil {
				failures++
				fmt.Printf("  %s: ERROR: %v\n", r.Did, r.Err)
				continue
			}
			announcement := "emitted #sync/#identity/#account"
			if dryRun {
				announcement = "would emit #sync/#identity/#account"
			}
			if r.Inactive {
				announcement = "inactive repo; no firehose events"
			}
			switch {
			case dryRun && r.Recommitted:
				fmt.Printf("  %s: would recommit (rev %q -> new TID); %s\n", r.Did, r.OldRev, announcement)
			case dryRun:
				fmt.Printf("  %s: rev %q already valid; %s\n", r.Did, r.OldRev, announcement)
			case r.Recommitted:
				fmt.Printf("  %s: recommitted rev %q -> %q, head %s -> %s; %s\n", r.Did, r.OldRev, r.NewRev, r.OldHead, r.NewHead, announcement)
			default:
				fmt.Printf("  %s: rev %q already valid; %s\n", r.Did, r.OldRev, announcement)
			}
		}
		if failures > 0 {
			return fmt.Errorf("%d repo(s) failed", failures)
		}
		return nil
	},
}

var runGcRepos = &cli.Command{
	Name:  "gc-repos",
	Usage: "Delete blocks unreachable from repos' current head commits",
	Description: "For each listed repo, walks the MST at the current head and deletes every block " +
		"not reachable from it: superseded MST nodes, blocks of deleted or overwritten records, " +
		"and historical commit objects — the strata accumulated before commits started deleting " +
		"their removedCids. This shrinks the database and future getRepo exports.\n\n" +
		"Dry-run by default; pass --confirm to apply. Best run with the PDS STOPPED: a repo that it " +
		"changes meanwhile is left alone. For SQLite, run VACUUM afterwards to return the freed space to the OS. " +
		"The repos themselves are never mutated: no new commits, no firehose events.",
	Flags: []cli.Flag{
		&cli.StringSliceFlag{
			Name:     "dids",
			Usage:    "repos to process (repeat the flag or comma-separate)",
			Required: true,
		},
		&cli.BoolFlag{
			Name:  "confirm",
			Usage: "actually delete garbage blocks (otherwise dry-run)",
		},
	},
	Action: func(cmd *cli.Context) error {
		dids := cmd.StringSlice("dids")
		if len(dids) == 0 {
			return fmt.Errorf("at least one --dids value is required")
		}
		for _, d := range dids {
			if _, err := atmos.ParseDID(d); err != nil {
				return fmt.Errorf("invalid did %q: %w", d, err)
			}
		}

		gdb, err := newDb(cmd)
		if err != nil {
			return err
		}

		dryRun := !cmd.Bool("confirm")
		if dryRun {
			fmt.Println("DRY RUN — no changes will be made. Re-run with --confirm to apply.")
		} else {
			fmt.Println("APPLYING changes. Repos that a running PDS changes meanwhile are left alone.")
		}

		logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
		results, err := server.RunRepoGcMigration(context.Background(), gdb, server.RepoGcOptions{
			Dids:              dids,
			DryRun:            dryRun,
			BlockstoreVariant: cmd.String("blockstore-variant"),
			Logger:            logger,
		})
		if err != nil {
			return err
		}

		var failures, leftAlone int
		for _, r := range results {
			if r.LeftAlone() {
				leftAlone++
				fmt.Printf("  %s: left alone: %v\n", r.Did, r.Err)
				continue
			}
			if r.Err != nil {
				failures++
				fmt.Printf("  %s: ERROR: %v\n", r.Did, r.Err)
				continue
			}
			switch {
			case dryRun && r.RemovedBlocks > 0:
				fmt.Printf("  %s: would delete %d of %d blocks (head %s, %d live)\n", r.Did, r.RemovedBlocks, r.TotalBlocks, r.Head, r.LiveBlocks)
			case dryRun:
				fmt.Printf("  %s: already clean (head %s, %d live)\n", r.Did, r.Head, r.LiveBlocks)
			case r.RemovedBlocks > 0:
				fmt.Printf("  %s: deleted %d of %d blocks (head %s, %d live)\n", r.Did, r.RemovedBlocks, r.TotalBlocks, r.Head, r.LiveBlocks)
			default:
				fmt.Printf("  %s: already clean (head %s, %d live)\n", r.Did, r.Head, r.LiveBlocks)
			}
		}
		if leftAlone > 0 {
			fmt.Printf("%d repo(s) left alone. Run this again for them, best with the PDS stopped.\n", leftAlone)
		}
		if failures+leftAlone > 0 {
			return fmt.Errorf("%d repo(s) failed and %d left alone", failures, leftAlone)
		}
		if !dryRun {
			fmt.Println("Done. For SQLite, run VACUUM to return freed space to the OS.")
		}
		return nil
	},
}

var runUnpackRecentBlocks = &cli.Command{
	Name:  "unpack-recent-blocks",
	Usage: "Move accounts' last blocks to where older versions look for them",
	Description: "A later version keeps the blocks of each account's last commits together in the table recent_blocks. " +
		"Versions that don't know it don't find those: writes, exports and proofs of these accounts would fail. " +
		"This moves them to the table blocks, so that any version can be started afterwards.\n\n" +
		"It is only needed to go straight back to such a version. This version does the same by itself while it runs, " +
		"and its log says when it is done. An import that was cut off, or a deletion, needs this version to run once more: " +
		"the command says so at its end.\n\n" +
		"Dry-run by default, which says how many accounts are left; pass --confirm to apply. The PDS MUST be stopped " +
		"while this runs. It can be interrupted at any time and run again. On a spinning disk it can take hours.",
	Flags: []cli.Flag{
		&cli.BoolFlag{
			Name:  "confirm",
			Usage: "actually move them (otherwise dry-run)",
		},
	},
	Action: func(cmd *cli.Context) error {
		gdb, err := newDb(cmd)
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		left, err := server.CountRecentBlocks(ctx, gdb)
		if err != nil {
			return err
		}
		if !cmd.Bool("confirm") {
			fmt.Fprintf(cmd.App.Writer, "DRY RUN: %d accounts are left. Re-run with --confirm to move their last blocks.\n", left)
			return nil
		}
		fmt.Fprintf(cmd.App.Writer, "%d accounts to move. Ensure the PDS is STOPPED.\n", left)
		logger := slog.New(slog.NewTextHandler(cmd.App.Writer, &slog.HandlerOptions{Level: slog.LevelInfo}))
		left, err = server.RunUnpackRecentBlocks(ctx, gdb, logger)
		stopped := ctx.Err() != nil
		if err != nil { // then left can be from before it
			var countErr error
			if left, countErr = server.CountRecentBlocks(context.Background(), gdb); countErr != nil {
				return errors.Join(err, countErr)
			}
		}
		if left > 0 {
			fmt.Fprintf(cmd.App.Writer, "%d accounts are left. Run this again before you start an older version.\n", left)
			if stopped {
				return nil
			}
			return errors.Join(err, fmt.Errorf("%d accounts are left", left))
		}
		if err != nil && !stopped {
			return err
		}
		rest, err := server.ReadUnfinished(context.Background(), gdb)
		if err != nil {
			return err
		}
		if n := len(rest.Imports) + len(rest.Deletions); n > 0 {
			fmt.Fprintf(cmd.App.Writer, "Done. 0 accounts are left. But don't start an older version yet: the server stopped before it had finished something that older versions don't know of (imports: %d, deletions of accounts: %d). Start this version again first, and wait until its log says when any version can be started.\n", len(rest.Imports), len(rest.Deletions))
			return nil
		}
		fmt.Fprintln(cmd.App.Writer, "Done. 0 accounts are left, and any version can be started.")
		return nil
	},
}

var runCreateAgent = &cli.Command{
	Name:  "create-agent",
	Usage: "creates an account for an automated agent, with the operator's recovery key first",
	Description: "Creates an agent account on this PDS (random password, placeholder email: agents sign in via OAuth). " +
		"The genesis PLC operation's rotationKeys put --recovery-key FIRST, before the PDS's own key, so the operator " +
		"holds identity recovery offline. It writes no records.\n\n" +
		"Uses the same config as `run` (COCOON_* env vars): needs the database, rotation key, JWK, and PLC settings. " +
		"It opens the PDS's database and can run while the PDS does, if the PDS has this version or a later one. " +
		"Stop an older one first: its next writes would fail, and no relay would hear of the new account.",
	Flags: []cli.Flag{
		&cli.StringFlag{
			Name:     "handle",
			Required: true,
			Usage:    "handle for the agent account, e.g. assistant.agents.example.com",
		},
		&cli.StringFlag{
			Name:    "recovery-key",
			Aliases: []string{"recovery"},
			Usage:   "did:key held offline by the operator; placed FIRST in the genesis operation's rotationKeys",
		},
		&cli.StringSliceFlag{
			Name:  "agent-of",
			Usage: "DID of a principal the agent acts for; adds https://ident.link/agent-of/<did> to the genesis operation's alsoKnownAs (repeatable)",
		},
		&cli.StringSliceFlag{
			Name:  "also-known-as",
			Usage: "an extra https URI for the genesis operation's alsoKnownAs (repeatable)",
		},
		&cli.BoolFlag{
			Name:  "no-recovery-key",
			Usage: "explicitly create the agent without an operator recovery key (not recommended)",
		},
		&cli.StringFlag{
			Name:    "plc-url",
			Usage:   "PLC directory (same as run; e.g. a local directory for testing)",
			EnvVars: []string{"COCOON_PLC_URL"},
			Value:   identity.DefaultPlcURL,
		},
	},
	Action: func(cmd *cli.Context) error {
		recoveryKey := cmd.String("recovery-key")
		if recoveryKey == "" && !cmd.Bool("no-recovery-key") {
			return fmt.Errorf("--recovery-key is required (pass --no-recovery-key to create the agent without one)")
		}

		s, err := newAgentServer(cmd)
		if err != nil {
			return err
		}

		// The offline command may run against a fresh database; apply the
		// same migrations Serve applies at startup.
		if err := s.Migrate(cmd.Context); err != nil {
			return fmt.Errorf("error migrating database: %w", err)
		}

		aka := cmd.StringSlice("also-known-as")
		for _, did := range cmd.StringSlice("agent-of") {
			aka = append(aka, plc.IdentLinkAgentOfPrefix+did)
		}
		res, err := s.CreateAgent(context.Background(), server.CreateAgentArgs{
			Handle:      cmd.String("handle"),
			RecoveryKey: recoveryKey,
			AlsoKnownAs: aka,
		})
		if err != nil {
			return fmt.Errorf("error creating agent: %w", err)
		}

		fmt.Printf("Agent created.\nDID: %s\nHandle: %s\n", res.Did, res.Handle)
		return nil
	},
}

// newAgentServer builds a *server.Server for offline agent creation, using the
// same config as `run` (COCOON_* env vars). It does not start serving.
func newAgentServer(cmd *cli.Context) (*server.Server, error) {
	return server.New(&server.Args{
		Logger:            slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelWarn})),
		Addr:              "localhost:0",
		DbName:            cmd.String("db-name"),
		DbType:            cmd.String("db-type"),
		DatabaseURL:       cmd.String("database-url"),
		Did:               cmd.String("did"),
		Hostname:          cmd.String("hostname"),
		HandleDomains:     cmd.StringSlice("handle-domains"),
		RotationKeyPath:   cmd.String("rotation-key-path"),
		JwkPath:           cmd.String("jwk-path"),
		ContactEmail:      cmd.String("contact-email"),
		Version:           Version,
		Relays:            cmd.StringSlice("relays"),
		AdminPassword:     cmd.String("admin-password"),
		RequireInvite:     cmd.Bool("require-invite"),
		SessionSecret:     cmd.String("session-secret"),
		BlockstoreVariant: server.MustReturnBlockstoreVariant(cmd.String("blockstore-variant")),
		PlcURL:            cmd.String("plc-url"),
	})
}

// newDb opens the database, unless it needs something that this version doesn't know. A
// command that undoes such a thing passes its name.
func newDb(cmd *cli.Context, undoes ...string) (*gorm.DB, error) {
	gdb, err := openDb(cmd)
	if err != nil {
		return nil, err
	}
	if err := db.CheckNeeds(gdb, undoes...); err != nil {
		return nil, err
	}
	return gdb, nil
}

func openDb(cmd *cli.Context) (*gorm.DB, error) {
	dbType := cmd.String("db-type")
	if dbType == "" {
		dbType = "sqlite"
	}

	switch dbType {
	case "postgres":
		databaseURL := cmd.String("database-url")
		if databaseURL == "" {
			return nil, fmt.Errorf("COCOON_DATABASE_URL or DATABASE_URL must be set when using postgres")
		}
		return gorm.Open(postgres.Open(databaseURL), &gorm.Config{Logger: server.NewGormLogger(slog.Default())})
	default:
		dbName := cmd.String("db-name")
		if dbName == "" {
			dbName = "cocoon.db"
		}
		// Commands write a little and then exit, so wait for the disk.
		return gorm.Open(server.SQLiteDialector(dbName, true), &gorm.Config{Logger: server.NewGormLogger(slog.Default())})
	}
}

// newServeLogger returns the run command's logger: JSON records to w at the
// level named by --log-level, or debug when --debug is set.
func newServeLogger(w io.Writer, levelName string, debug bool) *slog.Logger {
	level, err := logging.ParseLevel(levelName)
	if debug {
		level = slog.LevelDebug
	}
	logger := logging.New(w, level)
	if err != nil {
		logger.Warn("unknown log level, using info", "log_level", levelName)
	}
	return logger
}
