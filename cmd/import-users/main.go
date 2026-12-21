// Command import-users performs a one-time import of exported website users
// and roles into identity-service's Postgres database.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"github.com/joho/godotenv"
	"github.com/kthaisociety/identity-service/internal/database"
	"github.com/kthaisociety/identity-service/internal/userimport"
)

var errUsage = errors.New("usage: import-users [--dry-run] <users.json | ->")

func main() {
	_ = godotenv.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Getenv("DATABASE_URL")); err != nil {
		if errors.Is(err, errUsage) {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		log.Fatal(err)
	}
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer, databaseURL string) error {
	fs := flag.NewFlagSet("import-users", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dryRun := fs.Bool("dry-run", false, "validate input and database conflicts without committing")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		return errUsage
	}
	if databaseURL == "" {
		return errors.New("DATABASE_URL is required")
	}

	r := stdin
	if path := fs.Arg(0); path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("opening input: %w", err)
		}
		defer f.Close()
		r = f
	}

	records, err := userimport.Decode(r)
	if err != nil {
		return fmt.Errorf("invalid input: %w", err)
	}

	db, err := database.Open(ctx, databaseURL)
	if err != nil {
		return err
	}
	if sqlDB, err := db.DB(); err == nil {
		defer sqlDB.Close()
	}

	summary, err := userimport.Run(ctx, db, records, userimport.Options{DryRun: *dryRun})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "dry_run=%t imported=%d existing=%d roles_added=%d\n", *dryRun, summary.Imported, summary.Existing, summary.RolesAdded)
	return err
}
