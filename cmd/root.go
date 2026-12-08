package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"xorkevin.dev/bitcensus/census/localcensus"
	"xorkevin.dev/kerrors"
	"xorkevin.dev/klog"
)

type (
	Cmd struct {
		rootCmd     *cobra.Command
		log         *klog.LevelLogger
		c           *localcensus.Service
		version     string
		rootFlags   rootFlags
		censusFlags censusFlags
		docFlags    docFlags
	}

	rootFlags struct {
		cfgFile  string
		logLevel string
		logJSON  bool
	}

	censusFlags struct {
		update   bool
		prune    bool
		checksum bool
		dryRun   bool
		before   string
		repair   bool
		readOnly bool
		repo     string
	}
)

func New() *Cmd {
	return &Cmd{}
}

func (c *Cmd) Execute() {
	buildinfo := ReadVCSBuildInfo()
	c.version = buildinfo.ModVersion
	rootCmd := &cobra.Command{
		Use:               "bitcensus",
		Short:             "A file system census utility",
		Long:              `A file system census utility`,
		Version:           c.version,
		PersistentPreRun:  c.initConfig,
		PersistentPostRun: c.postCmd,
		DisableAutoGenTag: true,
	}
	rootCmd.PersistentFlags().StringVar(&c.rootFlags.cfgFile, "config", "", "config file (default is $XDG_CONFIG_HOME/bitcensus.json)")
	rootCmd.PersistentFlags().StringVar(&c.rootFlags.logLevel, "log-level", "info", "log level")
	rootCmd.PersistentFlags().BoolVar(&c.rootFlags.logJSON, "log-json", false, "output json logs")

	viper.SetDefault("datadir", getXDGDataDir())
	viper.SetDefault("repos", map[string]localcensus.RepoConfig{})

	c.rootCmd = rootCmd

	c.addCensusCmds(rootCmd)
	rootCmd.AddCommand(c.getDocCmd())

	if err := rootCmd.Execute(); err != nil {
		c.logFatal(err)
		return
	}
}

// initConfig reads in config file and ENV variables if set.
func (c *Cmd) initConfig(cmd *cobra.Command, args []string) {
	var handler *klog.SlogHandler
	var level klog.Level
	if err := level.UnmarshalText([]byte(c.rootFlags.logLevel)); err != nil {
		level = klog.LevelInfo
	}
	if c.rootFlags.logJSON {
		handler = klog.NewJSONSlogHandler(os.Stderr, &klog.CommonSlogHandlerOpts{
			Level:           level,
			FieldTime:       "t",
			FieldTimeLoc:    time.UTC,
			FieldTimeFormat: time.RFC3339Nano,
			FieldSrc:        "src",
		}, nil)
	} else {
		handler = klog.NewTextSlogHandler(os.Stderr, &klog.CommonSlogHandlerOpts{
			Level:           level,
			FieldTime:       "t",
			FieldTimeLoc:    time.Local,
			FieldTimeFormat: time.Kitchen,
			FieldSrc:        "",
		}, &klog.SlogHandlerOpts{
			FieldMod: "",
		})
	}
	c.log = klog.NewLevelLogger(klog.New(klog.OptHandler(handler)))

	if c.rootFlags.cfgFile != "" {
		viper.SetConfigFile(c.rootFlags.cfgFile)
	} else {
		viper.SetConfigName("bitcensus")
		viper.AddConfigPath(".")

		// Search config in $XDG_CONFIG_HOME/bitcensus directory
		if cfgdir, err := os.UserConfigDir(); err != nil {
			c.log.WarnErr(context.Background(), kerrors.WithMsg(err, "Failed reading user config dir"))
		} else {
			viper.AddConfigPath(filepath.Join(cfgdir, "bitcensus"))
		}
	}

	viper.SetEnvPrefix("BITCENSUS")
	viper.AutomaticEnv() // read in environment variables that match
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "__"))

	// If a config file is found, read it in.
	if err := viper.ReadInConfig(); err != nil {
		c.log.Debug(context.Background(), "Failed reading config", klog.AString("err", err.Error()))
	} else {
		c.log.Debug(context.Background(), "Using config", klog.AString("file", viper.ConfigFileUsed()))
	}
}

func (c *Cmd) getCensus() (*localcensus.Service, error) {
	if c.c != nil {
		return c.c, nil
	}

	var cfg localcensus.Config
	if err := viper.Unmarshal(&cfg); err != nil {
		c.logFatal(kerrors.WithMsg(err, "Failed to read bitcensus config"))
		return nil, nil
	}
	if cfg.DataDir == "" {
		cfg.DataDir = "."
	}
	cen, err := localcensus.NewService(context.Background(), c.log.Logger, cfg)
	if err != nil {
		return nil, err
	}
	c.c = cen
	return cen, nil
}

func (c *Cmd) postCmd(cmd *cobra.Command, args []string) {
	if err := c.close(); err != nil {
		c.logFatal(err)
		return
	}
}

func (c *Cmd) close() (retErr error) {
	if c.c != nil {
		if err := c.c.Close(); err != nil {
			retErr = errors.Join(retErr, err)
		}
		c.c = nil
	}
	return
}

func (c *Cmd) logFatal(err error) {
	if e := c.close(); e != nil {
		err = errors.Join(err, e)
	}
	if c.log == nil {
		fmt.Fprintln(os.Stderr, err)
	} else {
		c.log.Err(context.Background(), err)
	}
	os.Exit(1)
}

func (c *Cmd) exit(code int) {
	if err := c.close(); err != nil {
		c.log.Err(context.Background(), err)
	}
	os.Exit(code)
}

func getXDGDataDir() string {
	if s := os.Getenv("XDG_DATA_HOME"); s != "" {
		return path.Join(filepath.ToSlash(s), "bitcensus")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return path.Join(filepath.ToSlash(home), ".local", "share", "bitcensus")
	}
	return ""
}
