package cmd

import (
	"context"
	"os"
	"time"

	"github.com/spf13/cobra"
	"xorkevin.dev/bitcensus/census/localcensus"
	"xorkevin.dev/kerrors"
	"xorkevin.dev/klog"
)

func (c *Cmd) addCensusCmds(cmd *cobra.Command) {
	syncCmd := &cobra.Command{
		Use:               "sync",
		Short:             "Syncs repo dbs",
		Long:              `Syncs repo dbs`,
		Run:               c.execSync,
		DisableAutoGenTag: true,
	}
	syncCmd.PersistentFlags().BoolVarP(&c.censusFlags.update, "update", "u", false, "updates files in db even if checksum differs")
	syncCmd.PersistentFlags().BoolVar(&c.censusFlags.prune, "prune", false, "removes deleted files from the db")
	syncCmd.PersistentFlags().BoolVarP(&c.censusFlags.checksum, "checksum", "c", false, "re-verifies files regardless of file size and modtime heuristic")
	syncCmd.PersistentFlags().BoolVarP(&c.censusFlags.dryRun, "dry-run", "n", false, "do not modify the db and dry run the operation")
	syncCmd.PersistentFlags().StringVarP(&c.censusFlags.repo, "repo", "r", "", "repo name (empty means all)")
	cmd.AddCommand(syncCmd)

	verifyCmd := &cobra.Command{
		Use:               "verify",
		Short:             "Verifies files",
		Long:              `Verifies files`,
		Run:               c.execVerify,
		DisableAutoGenTag: true,
	}
	verifyCmd.PersistentFlags().StringVarP(&c.censusFlags.before, "before", "b", "168h", "age of files to verify (\"now\" will verify all)")
	verifyCmd.PersistentFlags().BoolVar(&c.censusFlags.repair, "repair", false, "attempt to repair corrupted files")
	verifyCmd.PersistentFlags().BoolVar(&c.censusFlags.readOnly, "read-only", false, "do not write to any files, including parity files")
	verifyCmd.PersistentFlags().StringVarP(&c.censusFlags.repo, "repo", "r", "", "repo name (empty means all)")
	cmd.AddCommand(verifyCmd)

	exportCmd := &cobra.Command{
		Use:               "export",
		Short:             "Exports repo data",
		Long:              `Exports repo data`,
		Run:               c.execExport,
		DisableAutoGenTag: true,
	}
	exportCmd.PersistentFlags().StringVarP(&c.censusFlags.repo, "repo", "r", "", "repo name")
	exportCmd.MarkPersistentFlagRequired("repo")
	cmd.AddCommand(exportCmd)

	importCmd := &cobra.Command{
		Use:               "import",
		Short:             "Imports repo data",
		Long:              `Imports repo data`,
		Run:               c.execImport,
		DisableAutoGenTag: true,
	}
	importCmd.PersistentFlags().BoolVarP(&c.censusFlags.update, "update", "u", false, "overwrite existing files in the db")
	importCmd.PersistentFlags().StringVarP(&c.censusFlags.repo, "repo", "r", "", "repo name")
	importCmd.MarkPersistentFlagRequired("repo")
	cmd.AddCommand(importCmd)

	pruneCmd := &cobra.Command{
		Use:               "prune",
		Short:             "Prunes repo data",
		Long:              `Prunes repo metadata and storage, e.g. unreachable extents`,
		Run:               c.execPrune,
		DisableAutoGenTag: true,
	}
	cmd.AddCommand(pruneCmd)
}

func (c *Cmd) execSync(cmd *cobra.Command, args []string) {
	var verifyBefore time.Time
	if c.censusFlags.checksum {
		verifyBefore = time.Now().Round(0)
	}
	flags := localcensus.IngestFlags{
		Update:       c.censusFlags.update,
		Prune:        c.censusFlags.prune,
		VerifyBefore: verifyBefore,
		DryRun:       c.censusFlags.dryRun,
	}

	cen, err := c.getCensus()
	if err != nil {
		c.logFatal(err)
		return
	}
	if c.censusFlags.repo != "" {
		if _, invalidFileCount, _, err := cen.SyncRepo(context.Background(), c.censusFlags.repo, flags); err != nil {
			c.logFatal(err)
			return
		} else if invalidFileCount != 0 {
			c.exit(2)
			return
		}
	} else {
		if ok, err := cen.SyncRepos(context.Background(), flags); err != nil {
			c.logFatal(err)
			return
		} else if !ok {
			c.exit(2)
			return
		}
	}
}

func (c *Cmd) execVerify(cmd *cobra.Command, args []string) {
	var before time.Time
	timeStr := "now"
	if c.censusFlags.before != "" && c.censusFlags.before != "now" {
		dur, err := time.ParseDuration(c.censusFlags.before)
		if err != nil {
			c.logFatal(kerrors.WithMsg(err, "Invalid duration"))
			return
		}
		before = time.Now().Round(0).Add(-dur)
		timeStr = before.Format(time.RFC3339)
	}

	cen, err := c.getCensus()
	if err != nil {
		c.logFatal(err)
		return
	}

	c.log.Info(context.Background(), "Verifying files",
		klog.AString("before", timeStr),
	)

	flags := localcensus.VerifyFlags{
		Before:   before,
		Repair:   c.censusFlags.repair,
		ReadOnly: c.censusFlags.readOnly,
	}
	if c.censusFlags.repo != "" {
		if _, invalidFileCount, _, err := cen.VerifyRepo(context.Background(), c.censusFlags.repo, flags); err != nil {
			c.logFatal(err)
			return
		} else if invalidFileCount != 0 {
			c.exit(2)
			return
		}
	} else {
		if _, invalidFileCount, err := cen.VerifyRepos(context.Background(), flags); err != nil {
			c.logFatal(err)
			return
		} else if invalidFileCount != 0 {
			c.exit(2)
			return
		}
	}
}

func (c *Cmd) execExport(cmd *cobra.Command, args []string) {
	if c.censusFlags.repo == "" {
		c.logFatal(kerrors.WithMsg(nil, "Repo must be provided"))
		return
	}

	cen, err := c.getCensus()
	if err != nil {
		c.logFatal(err)
		return
	}

	if err := cen.ExportRepo(context.Background(), c.censusFlags.repo, os.Stdout); err != nil {
		c.logFatal(err)
		return
	}
}

func (c *Cmd) execImport(cmd *cobra.Command, args []string) {
	if c.censusFlags.repo == "" {
		c.logFatal(kerrors.WithMsg(nil, "Repo must be provided"))
		return
	}

	cen, err := c.getCensus()
	if err != nil {
		c.logFatal(err)
		return
	}

	if err := cen.ImportRepo(context.Background(), c.censusFlags.repo, os.Stdin, c.censusFlags.update); err != nil {
		c.logFatal(err)
		return
	}
}

func (c *Cmd) execPrune(cmd *cobra.Command, args []string) {
	cen, err := c.getCensus()
	if err != nil {
		c.logFatal(err)
		return
	}

	if err := cen.PruneExtents(context.Background()); err != nil {
		c.logFatal(err)
		return
	}
}
