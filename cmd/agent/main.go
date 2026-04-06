package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"dpp-test/internal/agent"
)

func main() {
	global := flag.NewFlagSet("agent", flag.ContinueOnError)
	global.SetOutput(os.Stderr)
	dbPath := global.String("db-path", envOrDefault("HONEYPOT_DB_PATH", "./honeypot.db"), "path to SQLite DB")
	logPath := global.String("log-path", os.Getenv("HONEYPOT_LOG_PATH"), "path to activation log")
	if err := global.Parse(os.Args[1:]); err != nil {
		exitErr(fmt.Errorf("%w: %v", agent.ErrUsage, err))
	}

	args := global.Args()
	if len(args) < 1 {
		printUsage()
		os.Exit(1)
	}

	app, err := agent.New(*dbPath, *logPath)
	if err != nil {
		exitErr(err)
	}

	cmd := args[0]
	cmdArgs := args[1:]

	switch cmd {
	case "place":
		err = app.Place(cmdArgs)
	case "check":
		err = app.Check()
	case "list":
		err = app.List()
	case "help", "--help", "-h":
		printUsage()
		return
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}

	if err != nil {
		exitErr(err)
	}
}

func exitErr(err error) {
	if errors.Is(err, agent.ErrUsage) {
		fmt.Fprintln(os.Stderr, err)
		printUsage()
		os.Exit(2)
	}

	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func printUsage() {
	fmt.Println(`Usage:
  agent [--db-path=./honeypot.db] [--log-path=/path/to/activations.log] <command> [options]
  agent place --type=file --path=/tmp/secret.txt --content="password=supersecret123"
  agent place --type=credential --target=registry --name=HoneyUser --password=fakePass
  agent place --type=credential --target=browser --url=example.com --login=honey
  agent check
  agent list`)
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
