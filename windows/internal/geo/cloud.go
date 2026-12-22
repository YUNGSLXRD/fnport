package geo

import (
	_ "embed"
	"net/netip"
	"strings"
)

//go:embed cloud_ipv4.txt
var cloudIPv4 string

// CloudRegion describes an IPv4 allocation published by a cloud provider.
type CloudRegion struct {
	Provider string
	Region   string
}

// Label returns the provider and its region code, when known.
func (r CloudRegion) Label() string {
	if r.Provider == "" {
		return "Регион неизвестен"
	}
	if r.Region == "" {
		return r.Provider + " · регион неизвестен"
	}
	return r.Provider + " · " + r.Region
}

// Region names and countries refer to the published allocation, not an
// individual server. Keep the original provider code in diagnostics.
var regionalNames = map[string]struct{ name, country string }{
	"eu-central-1":      {"Франкфурт", "DE"},
	"eu-central-2":      {"Цюрих", "CH"},
	"eu-west-1":         {"Ирландия", "IE"},
	"eu-west-2":         {"Лондон", "GB"},
	"eu-west-3":         {"Париж", "FR"},
	"eu-south-1":        {"Милан", "IT"},
	"eu-south-2":        {"Испания", "ES"},
	"eu-north-1":        {"Стокгольм", "SE"},
	"il-central-1":      {"Тель-Авив", "IL"},
	"europe-central2":   {"Варшава", "PL"},
	"europe-north1":     {"Финляндия", "FI"},
	"europe-north2":     {"Стокгольм", "SE"},
	"europe-southwest1": {"Мадрид", "ES"},
	"europe-west1":      {"Бельгия", "BE"},
	"europe-west2":      {"Лондон", "GB"},
	"europe-west3":      {"Франкфурт", "DE"},
	"europe-west4":      {"Нидерланды", "NL"},
	"europe-west6":      {"Цюрих", "CH"},
	"europe-west8":      {"Милан", "IT"},
	"europe-west9":      {"Париж", "FR"},
	"europe-west10":     {"Берлин", "DE"},
	"europe-west12":     {"Турин", "IT"},
	"me-west1":          {"Тель-Авив", "IL"},
}

func (r CloudRegion) CountryCode() string {
	return regionalNames[r.Region].country
}

func (r CloudRegion) DisplayLabel() string {
	if name, ok := regionalNames[r.Region]; ok {
		r.Region = name.name
	}
	return r.Label()
}

var cloudPrefixes = loadCloudPrefixes(cloudIPv4)

func loadCloudPrefixes(data string) map[netip.Prefix]CloudRegion {
	prefixes := make(map[netip.Prefix]CloudRegion)
	for line := range strings.SplitSeq(data, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		r := CloudRegion{Region: fields[1]}
		switch fields[0] {
		case "aws":
			r.Provider = "AWS"
		case "gcp":
			r.Provider = "Google Cloud"
		default:
			panic("unknown cloud provider in cloud_ipv4.txt")
		}
		if strings.EqualFold(r.Region, "global") {
			r.Region = ""
		}
		for _, raw := range fields[2:] {
			prefix := netip.MustParsePrefix(raw)
			if old, exists := prefixes[prefix]; !exists {
				prefixes[prefix] = r
			} else if old.Provider != r.Provider {
				prefixes[prefix] = CloudRegion{}
			} else if old.Region != r.Region {
				prefixes[prefix] = CloudRegion{Provider: r.Provider}
			}
		}
	}
	return prefixes
}

// CloudOf uses the most specific published network. Global allocations can
// identify the provider without locating a server in a single region.
func CloudOf(addr netip.Addr) CloudRegion {
	addr = addr.Unmap()
	if !addr.Is4() {
		return CloudRegion{}
	}
	for bits := 32; bits >= 0; bits-- {
		if r, found := cloudPrefixes[netip.PrefixFrom(addr, bits).Masked()]; found {
			return r
		}
	}
	return CloudRegion{}
}
