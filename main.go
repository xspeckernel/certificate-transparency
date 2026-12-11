package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/client"
	"github.com/google/certificate-transparency-go/jsonclient"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type Config struct {
	LogServers    []string
	OutputDir     string
	MonitorDomains []string
	CheckInterval string
	IncludeSubdomains bool
	ExcludeExpired bool
	MinNotAfter    string
}

type CertEntry struct {
	Domain       string    `json:"domain"`
	Issuer       string    `json:"issuer"`
	NotBefore    string    `json:"not_before"`
	NotAfter     string    `json:"not_after"`
	SerialNumber string    `json:"serial_number"`
	Fingerprint  string    `json:"fingerprint"`
	SANs         []string  `json:"sans"`
	LogServer    string    `json:"log_server"`
	FoundAt      string    `json:"found_at"`
}

type MonitorResult struct {
	Domain   string      `json:"domain"`
	NewCerts []CertEntry `json:"new_certs"`
	Total    int         `json:"total"`
	CheckedAt string     `json:"checked_at"`
}

var cfg Config
var seenCerts = make(map[string]bool)
var seenMu sync.Mutex

var rootCmd = &cobra.Command{
	Use:   "ct-monitor",
	Short: "Certificate Transparency log monitor",
	Long:  "Monitor CT logs for new certificates matching domains",
}

var searchCmd = &cobra.Command{
	Use:   "search [domain]",
	Short: "Search CT logs for a domain",
	Args:  cobra.ExactArgs(1),
	Run:   runSearch,
}

var monitorCmd = &cobra.Command{
	Use:   "monitor",
	Short: "Continuously monitor CT logs",
	Run:   runMonitor,
}

var listLogsCmd = &cobra.Command{
	Use:   "list-logs",
	Short: "List known CT log servers",
	Run:   runListLogs,
}

var exportCmd = &cobra.Command{
	Use:   "export [domain]",
	Short: "Export certificates for domain to JSON",
	Args:  cobra.ExactArgs(1),
	Run:   runExport,
}

func init() {
	cobra.OnInitialize(initConfig)

	rootCmd.PersistentFlags().StringSliceVar(&cfg.LogServers, "logs", defaultLogServers(), "CT log servers")
	rootCmd.PersistentFlags().StringVar(&cfg.OutputDir, "output", "./ct-output", "Output directory")
	rootCmd.PersistentFlags().StringSliceVar(&cfg.MonitorDomains, "domains", []string{}, "Domains to monitor")
	rootCmd.PersistentFlags().StringVar(&cfg.CheckInterval, "interval", "1h", "Check interval")
	rootCmd.PersistentFlags().BoolVar(&cfg.IncludeSubdomains, "subdomains", true, "Include subdomains")
	rootCmd.PersistentFlags().BoolVar(&cfg.ExcludeExpired, "exclude-expired", true, "Exclude expired certs")
	rootCmd.PersistentFlags().StringVar(&cfg.MinNotAfter, "min-not-after", "", "Minimum notAfter date (RFC3339)")

	searchCmd.Flags().StringSliceVar(&cfg.LogServers, "logs", defaultLogServers(), "CT log servers")
	searchCmd.Flags().BoolVar(&cfg.IncludeSubdomains, "subdomains", true, "Include subdomains")
	searchCmd.Flags().BoolVar(&cfg.ExcludeExpired, "exclude-expired", true, "Exclude expired certs")

	rootCmd.AddCommand(searchCmd, monitorCmd, listLogsCmd, exportCmd)

	viper.BindPFlags(rootCmd.PersistentFlags())
}

func initConfig() {
	viper.SetConfigName("config")
	viper.SetConfigType("yaml")
	viper.AddConfigPath(".")
	viper.ReadInConfig()

	os.MkdirAll(cfg.OutputDir, 0755)
	loadSeenCerts()
}

func defaultLogServers() []string {
	return []string{
		"https://ct.googleapis.com/logs/argon2024",
		"https://ct.googleapis.com/logs/argon2025",
		"https://ct1.digicert-ct.com/log",
		"https://ct2.digicert-ct.com/log",
		"https://ct.cloudflare.com/logs/nimbus2024",
		"https://ct.cloudflare.com/logs/nimbus2025",
		"https://ct.sectigo.com/logs/sectigo-ct-2024",
		"https://ct.sectigo.com/logs/sectigo-ct-2025",
	}
}

func loadSeenCerts() {
	path := filepath.Join(cfg.OutputDir, "seen.json")
	data, err := os.ReadFile(path)
	if err == nil {
		var certs []string
		json.Unmarshal(data, &certs)
		for _, c := range certs {
			seenCerts[c] = true
		}
	}
}

func saveSeenCerts() {
	path := filepath.Join(cfg.OutputDir, "seen.json")
	var certs []string
	for k := range seenCerts {
		certs = append(certs, k)
	}
	data, _ := json.MarshalIndent(certs, "", "  ")
	os.WriteFile(path, data, 0644)
}

func runSearch(cmd *cobra.Command, args []string) {
	domain := args[0]
	ctx := context.Background()

	fmt.Printf("Searching CT logs for: %s\n", domain)

	var allCerts []CertEntry
	var wg sync.WaitGroup
	resultChan := make(chan []CertEntry, len(cfg.LogServers))

	for _, logServer := range cfg.LogServers {
		wg.Add(1)
		go func(server string) {
			defer wg.Done()
			certs := searchLog(ctx, server, domain)
			resultChan <- certs
		}(logServer)
	}

	go func() {
		wg.Wait()
		close(resultChan)
	}()

	for certs := range resultChan {
		allCerts = append(allCerts, certs...)
	}

	if len(allCerts) == 0 {
		fmt.Println("No certificates found")
		return
	}

	printCerts(allCerts)
	saveResults(domain, allCerts)
}

func searchLog(ctx context.Context, logServer, domain string) []CertEntry {
	c, err := client.New(logServer, &http.Client{Timeout: 30 * time.Second}, jsonclient.Options{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Client error for %s: %v\n", logServer, err)
		return nil
	}

	sth, err := c.GetSTH(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "STH error for %s: %v\n", logServer, err)
		return nil
	}

	entries, err := c.GetEntries(ctx, 0, sth.TreeSize-1)
	if err != nil {
		fmt.Fprintf(os.Stderr, "GetEntries error for %s: %v\n", logServer, err)
		return nil
	}

	var results []CertEntry
	for _, entry := range entries {
		certs := extractCerts(entry)
		for _, cert := range certs {
			if matchesDomain(cert, domain) {
				if cfg.ExcludeExpired && cert.NotAfter.Before(time.Now()) {
					continue
				}
				if cfg.MinNotAfter != "" {
					minTime, _ := time.Parse(time.RFC3339, cfg.MinNotAfter)
					if cert.NotAfter.Before(minTime) {
						continue
					}
				}

				fp := fingerprint(cert)
				seenMu.Lock()
				if !seenCerts[fp] {
					seenCerts[fp] = true
					results = append(results, CertEntry{
						Domain:       cert.Subject.CommonName,
						Issuer:       cert.Issuer.CommonName,
						NotBefore:    cert.NotBefore.Format(time.RFC3339),
						NotAfter:     cert.NotAfter.Format(time.RFC3339),
						SerialNumber: cert.SerialNumber.String(),
						Fingerprint:  fp,
						SANs:         cert.DNSNames,
						LogServer:    logServer,
						FoundAt:      time.Now().Format(time.RFC3339),
					})
				}
				seenMu.Unlock()
			}
		}
	}

	return results
}

func extractCerts(entry *ct.RawLogEntry) []*x509.Certificate {
	var certs []*x509.Certificate

	switch entry.EntryType {
	case ct.X509LogEntryType:
		if entry.X509Entry != nil {
			for _, asn1 := range entry.X509Entry.Data {
				cert, err := x509.ParseCertificate(asn1.Data)
				if err == nil {
					certs = append(certs, cert)
				}
			}
		}
	case ct.PrecertLogEntryType:
		if entry.PrecertEntry != nil {
			for _, asn1 := range entry.PrecertEntry.TBSCertificate {
				cert, err := x509.ParseCertificate(asn1)
				if err == nil {
					certs = append(certs, cert)
				}
			}
		}
	}

	return certs
}

func matchesDomain(cert *x509.Certificate, domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))

	if strings.EqualFold(cert.Subject.CommonName, domain) {
		return true
	}

	for _, san := range cert.DNSNames {
		san = strings.ToLower(san)
		if san == domain {
			return true
		}
		if cfg.IncludeSubdomains && strings.HasSuffix(san, "."+domain) {
			return true
		}
		if cfg.IncludeSubdomains && strings.HasSuffix(domain, "."+san) {
			return true
		}
	}

	return false
}

func fingerprint(cert *x509.Certificate) string {
	hash := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(hash[:])
}

func printCerts(certs []CertEntry) {
	fmt.Printf("\nFound %d certificate(s):\n\n", len(certs))
	for _, c := range certs {
		fmt.Printf("  Domain:       %s\n", c.Domain)
		fmt.Printf("  Issuer:       %s\n", c.Issuer)
		fmt.Printf("  Valid:        %s to %s\n", c.NotBefore[:10], c.NotAfter[:10])
		fmt.Printf("  Serial:       %s\n", c.SerialNumber)
		fmt.Printf("  Fingerprint:  %s\n", c.Fingerprint[:32]+"...")
		fmt.Printf("  SANs:         %s\n", strings.Join(c.SANs, ", "))
		fmt.Printf("  Log:          %s\n", c.LogServer)
		fmt.Printf("  Found:        %s\n\n", c.FoundAt)
	}
}

func saveResults(domain string, certs []CertEntry) {
	timestamp := time.Now().Format("20060102_150405")
	filename := filepath.Join(cfg.OutputDir, fmt.Sprintf("%s_%s.json", domain, timestamp))
	data, _ := json.MarshalIndent(certs, "", "  ")
	os.WriteFile(filename, data, 0644)
	fmt.Printf("Results saved to %s\n", filename)
}

func runMonitor(cmd *cobra.Command, args []string) {
	if len(cfg.MonitorDomains) == 0 {
		fmt.Fprintln(os.Stderr, "No domains specified for monitoring (use --domains)")
		os.Exit(1)
	}

	interval, err := time.ParseDuration(cfg.CheckInterval)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Invalid interval: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Monitoring %d domain(s) every %s\n", len(cfg.MonitorDomains), interval)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	runCheck()

	for range ticker.C {
		runCheck()
		saveSeenCerts()
	}
}

func runCheck() {
	ctx := context.Background()
	fmt.Printf("\n[%s] Checking CT logs...\n", time.Now().Format(time.RFC3339))

	for _, domain := range cfg.MonitorDomains {
		var newCerts []CertEntry

		for _, logServer := range cfg.LogServers {
			certs := searchLog(ctx, logServer, domain)
			newCerts = append(newCerts, certs...)
		}

		if len(newCerts) > 0 {
			fmt.Printf("  [%s] %d new certificate(s)\n", domain, len(newCerts))
			for _, c := range newCerts {
				fmt.Printf("    %s (expires %s)\n", c.Domain, c.NotAfter[:10])
			}
			saveResults(domain, newCerts)
		} else {
			fmt.Printf("  [%s] No new certificates\n", domain)
		}
	}
}

func runListLogs(cmd *cobra.Command, args []string) {
	fmt.Println("Configured CT Log Servers:")
	for i, server := range cfg.LogServers {
		fmt.Printf("  %d. %s\n", i+1, server)
	}
}

func runExport(cmd *cobra.Command, args []string) {
	domain := args[0]
	ctx := context.Background()

	var allCerts []CertEntry
	for _, logServer := range cfg.LogServers {
		certs := searchLog(ctx, logServer, domain)
		allCerts = append(allCerts, certs...)
	}

	if len(allCerts) == 0 {
		fmt.Println("No certificates found")
		return
	}

	filename := filepath.Join(cfg.OutputDir, fmt.Sprintf("%s_export.json", domain))
	data, _ := json.MarshalIndent(allCerts, "", "  ")
	os.WriteFile(filename, data, 0644)
	fmt.Printf("Exported %d certificates to %s\n", len(allCerts), filename)
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}