package config

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

var Data *ConfigData

const CgroupRoot = "/sys/fs/cgroup"

type ConfigData struct {
	TproxyPort   uint16
	Socks5Addr   string
	DNSAddr      netip.AddrPort
	DNSLog       bool
	ProgramNames []string
	CgroupPath   string
}

func init() {
	parseCmdFlag()

	if parsedCmdParam.showVersion {
		fmt.Printf("==> [beap version] goRuntime=%s gitHash=%s buildTime=%s\n", runtime.Version(), GitHash, BuildTime)
		os.Exit(0)
	}
	parseConfigFile()
	if err := validateConfigData(Data); err != nil {
		fmt.Fprintf(os.Stderr, "invalid config: %v\n", err)
		os.Exit(1)
	}
}

func parseConfigFile() {
	// TODO: implement
	Data = &ConfigData{
		Socks5Addr:   parsedCmdParam.socks5Addr,
		DNSLog:       parsedCmdParam.dnsLog,
		ProgramNames: parsedCmdParam.programNames.values,
		CgroupPath:   parsedCmdParam.cgroupPath,
	}
}

func validateConfigData(data *ConfigData) error {
	if data == nil {
		return fmt.Errorf("config data is nil")
	}
	tproxyPort, err := validatePort("tproxy port", parsedCmdParam.tproxyPort)
	if err != nil {
		return err
	}
	data.TproxyPort = tproxyPort
	dnsAddr, err := parseDNSAddr(parsedCmdParam.dnsAddr)
	if err != nil {
		return err
	}
	data.DNSAddr = dnsAddr
	if data.DNSLog && !data.DNSAddr.IsValid() {
		return fmt.Errorf("--dns-log requires --dns-addr")
	}
	if err := validateSocks5Addr(data.Socks5Addr); err != nil {
		return err
	}
	if data.CgroupPath != "" {
		if len(data.ProgramNames) != 0 {
			return fmt.Errorf("--cgroup and --program are mutually exclusive")
		}
		path, err := resolveCgroupPath(data.CgroupPath)
		if err != nil {
			return err
		}
		data.CgroupPath = path
	} else if len(data.ProgramNames) == 0 {
		return fmt.Errorf("specify --cgroup or at least one --program")
	}
	for _, name := range data.ProgramNames {
		if name == "" {
			return fmt.Errorf("process name cannot be empty")
		}
		if len(name) > 15 {
			return fmt.Errorf("process name %q is too long for task comm, max 15 bytes", name)
		}
	}
	return nil
}

func resolveCgroupPath(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("--cgroup requires an absolute path")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve cgroup %q: %w", path, err)
	}
	if !strings.HasPrefix(resolved, CgroupRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("--cgroup must target a subtree under %s", CgroupRoot)
	}
	if _, err := os.Stat(filepath.Join(resolved, "cgroup.controllers")); err != nil {
		return "", fmt.Errorf("check cgroup v2 directory %q: %w", resolved, err)
	}
	return resolved, nil
}

func validateSocks5Addr(addr string) error {
	if addr == "" {
		return fmt.Errorf("SOCKS5 proxy address is required")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid SOCKS5 proxy address %q: %w", addr, err)
	}
	if host == "" {
		return fmt.Errorf("invalid SOCKS5 proxy address %q: host is required", addr)
	}
	_, err = validatePort("SOCKS5 proxy port", port)
	return err
}

func validatePort(name, value string) (uint16, error) {
	port, err := strconv.ParseUint(value, 10, 16)
	if err != nil || port == 0 {
		return 0, fmt.Errorf("invalid %s %q", name, value)
	}
	return uint16(port), nil
}

// An invalid AddrPort means DNS redirection is disabled. Require a literal IPv4
// address so configuration never triggers DNS resolution before the hooks load.
func parseDNSAddr(value string) (netip.AddrPort, error) {
	if value == "" {
		return netip.AddrPort{}, nil
	}
	addr, err := netip.ParseAddrPort(value)
	if err != nil || !addr.Addr().Is4() || addr.Addr().IsUnspecified() ||
		addr.Addr().IsMulticast() || addr.Port() == 0 ||
		addr.Addr() == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.AddrPort{}, fmt.Errorf("invalid DNS redirect address %q: expected unicast IPv4:port with a nonzero port", value)
	}
	return addr, nil
}
