package cmd

import (
	"fmt"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/fsnotify/fsnotify"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/XMPlusDev/XMPlus/manager"
)

var (
	cfgFile string
	rootCmd = &cobra.Command{
		Use:  "XMPlus",
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			if cfgFile == "" && path.Base(os.Args[0]) == "xmplus" {
				if err := terminalMenu(); err != nil {
					log.Fatal(err)
				}
				return
			}
			if err := run(); err != nil {
				log.Fatal(err)
			}
		},
	}
)

func init() {
	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "Config file for XMPlus.")
}

func getConfig() (*viper.Viper, error) {
	config := viper.New()

	// Set custom path and name
	if cfgFile != "" {
		configName := path.Base(cfgFile)
		configFileExt := path.Ext(cfgFile)
		configNameOnly := strings.TrimSuffix(configName, configFileExt)
		configPath := path.Dir(cfgFile)
		config.SetConfigName(configNameOnly)
		config.SetConfigType(strings.TrimPrefix(configFileExt, "."))
		config.AddConfigPath(configPath)
		// Set ASSET Path and Config Path for XMPlus
		os.Setenv("XRAY_LOCATION_ASSET", configPath)
		os.Setenv("XRAY_LOCATION_CONFIG", configPath)
		if os.Getenv("XMPLUS_SHARED") == "1" && path.Dir(configPath) == nodeHome && path.Base(cfgFile) == "config.yml" {
			return workerConfig(configPath)
		}
	} else {
		// Set default config path
		config.SetConfigName("config")
		config.SetConfigType("yml")
		config.AddConfigPath(".")

	}

	if err := config.ReadInConfig(); err != nil {
		log.Panicf("Config file error: %s \n", err)
	}

	config.WatchConfig() // Watch the config

	return config, nil
}

// Plain YAML runs directly even if a previous managed installation left panel settings.
func useSupervisor(home string) bool {
	if _, err := os.Lstat(filepath.Join(home, ".panel.json")); os.IsNotExist(err) {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(home, "config.yml"))
	if err != nil {
		return true
	}
	if !strings.HasPrefix(string(raw), configHeader) {
		return false
	}
	root, err := parseHost(raw)
	if err != nil || len(field(root, "Nodes").Content) == 0 {
		return true
	}
	markers, _ := filepath.Glob(filepath.Join(home, "*", ".shared"))
	return len(markers) > 0 || strings.Contains(string(raw), "# Managed node ")
}

func run() error {
	// Install the shortcut even if a panel outage prevents startup.
	if exe, err := os.Executable(); err == nil && exe == sharedBinary && os.Getenv("XMPLUS_SHARED") == "1" && os.Geteuid() == 0 {
		if err := linkMenu(sharedBinary); err != nil {
			fmt.Fprintln(os.Stderr, "Cannot create xmplus shortcut. Use /usr/local/bin/XMPlus menu.")
		}
	}

	showVersion()

	name := cfgFile
	if name == "" {
		name = "config.yml"
	}
	if abs, err := filepath.Abs(name); err == nil && abs == nodeHome+"/config.yml" {
		if useSupervisor(nodeHome) {
			if !regular(abs) {
				return badHostConfig
			}
			return runHost(nodeHome)
		}
	}
	config, err := getConfig()
	if err != nil {
		return err
	}
	managerConfig := &manager.Config{}
	if err := config.Unmarshal(managerConfig); err != nil {
		return fmt.Errorf("Parse config file %v failed: %s \n", cfgFile, err)
	}

	if managerConfig.LogConfig != nil && managerConfig.LogConfig.Level == "debug" {
		log.SetReportCaller(true)
	}

	m := manager.New(managerConfig)
	lastTime := time.Now()
	config.OnConfigChange(func(e fsnotify.Event) {
		// Discarding event received within a short period of time after receiving an event.
		if time.Now().After(lastTime.Add(3 * time.Second)) {
			// Hot reload function
			fmt.Println("Config file changed:", e.Name)
			m.Close()
			// Delete old instance and trigger GC
			runtime.GC()
			if err := config.Unmarshal(managerConfig); err != nil {
				log.Panicf("Parse config file %v failed: %s \n", cfgFile, err)
			}

			if managerConfig.LogConfig != nil && managerConfig.LogConfig.Level == "debug" {
				log.SetReportCaller(true)
			}

			m.Start()
			lastTime = time.Now()
		}
	})

	m.Start()
	defer m.Close()
	if err := notifyReady(); err != nil {
		return err
	}

	startFleet(managerConfig)

	// Explicitly triggering GC to remove garbage from config loading.
	runtime.GC()
	// Running backend
	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, os.Interrupt, os.Kill, syscall.SIGTERM)
	<-osSignals

	return nil
}

func Execute() error {
	return rootCmd.Execute()
}
