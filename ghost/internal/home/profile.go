// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package home

import (
	"bufio"
	"encoding/hex"
	"net"
	"os"
	"strings"
)

// Service is what one open port means for a household, in plain French.
type Service struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto"`
	Product string `json:"product,omitempty"`
	What    string `json:"what"`           // ce que c'est
	Risk    string `json:"risk,omitempty"` // le risque dans la maison, s'il y en a un
	Level   string `json:"level"`          // info, low, medium, high
}

type svcInfo struct{ what, risk, level string }

var services = map[int]svcInfo{
	21:    {"transfert de fichiers (FTP)", "les mots de passe y circulent en clair : quiconque est sur le réseau peut les lire", "medium"},
	22:    {"accès à distance en ligne de commande (SSH)", "un mot de passe faible permet de prendre le contrôle de l'appareil", "medium"},
	23:    {"accès à distance ancien (Telnet)", "sans chiffrement et très visé par les logiciels malveillants (Mirai) : à désactiver", "high"},
	53:    {"résolution des noms de sites (DNS)", "", "info"},
	80:    {"page web d'administration", "si le mot de passe d'usine n'a pas été changé, n'importe qui sur le Wi-Fi peut modifier les réglages", "low"},
	443:   {"page web d'administration (chiffrée)", "", "info"},
	139:   {"partage de fichiers Windows (ancien)", "un rançongiciel arrivé sur un autre appareil peut se propager par là", "medium"},
	445:   {"partage de fichiers Windows", "un rançongiciel arrivé sur un autre appareil peut se propager par là ; à fermer si rien n'est partagé", "medium"},
	554:   {"flux vidéo d'une caméra (RTSP)", "souvent sans mot de passe : l'image peut être regardée depuis le réseau", "medium"},
	631:   {"impression (IPP)", "", "info"},
	9100:  {"impression directe", "", "info"},
	1900:  {"annonce automatique sur le réseau (UPnP)", "permet aux appareils d'ouvrir seuls des accès depuis Internet sur la box", "low"},
	3389:  {"bureau à distance Windows", "première porte d'entrée des rançongiciels : à fermer si vous ne l'utilisez pas", "high"},
	5000:  {"interface d'un stockage réseau (NAS) ou d'un appareil", "", "low"},
	5001:  {"interface d'un stockage réseau (NAS), chiffrée", "", "info"},
	5353:  {"découverte des appareils (Bonjour / mDNS)", "", "info"},
	5900:  {"prise de contrôle à distance (VNC)", "souvent protégée par un mot de passe court : à fermer si inutile", "high"},
	8008:  {"diffusion vers un téléviseur (Chromecast)", "", "info"},
	8009:  {"diffusion vers un téléviseur (Chromecast)", "", "info"},
	8080:  {"page web d'un appareil ou d'un service", "vérifiez qu'elle demande un mot de passe", "low"},
	62078: {"synchronisation d'un iPhone ou iPad", "", "info"},
}

// Explain tells what a port is and what it risks in the house.
func Explain(port int, proto, product string) Service {
	s := Service{Port: port, Proto: proto, Product: product, Level: "info"}
	if i, ok := services[port]; ok {
		s.What, s.Risk, s.Level = i.what, i.risk, i.level
	} else {
		s.What = "service réseau"
		if product != "" {
			s.What += " (" + product + ")"
		}
	}
	return s
}

// Guess says what kind of device this probably is, and why.
func Guess(ip, mac, vendor, hostname, os string, ports []int, gateway bool) (kind, why string) {
	has := func(p ...int) bool {
		for _, x := range ports {
			for _, y := range p {
				if x == y {
					return true
				}
			}
		}
		return false
	}
	v := strings.ToLower(vendor + " " + hostname + " " + os)
	in := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(v, w) {
				return true
			}
		}
		return false
	}
	switch {
	case gateway || strings.Contains(strings.ToLower(vendor), "livebox") || strings.Contains(strings.ToLower(vendor), "freebox") || strings.Contains(strings.ToLower(vendor), "sagemcom") || strings.Contains(strings.ToLower(vendor), "technicolor"):
		return "box Internet ou routeur", "c'est par lui que tous les appareils sortent sur Internet (passerelle du réseau)"
	case strings.HasPrefix(ip, "169.254."):
		return "adresse automatique", "adresse qu'un appareil se donne quand il n'a pas reçu de réglage réseau : souvent une carte réseau virtuelle de ce PC (WSL, Hyper-V, VPN), sans danger en soi"
	case in("hikvision", "dahua", "reolink", "ezviz", "foscam", "axis", "tp-link tapo") || has(554, 8554):
		return "caméra", "fabricant ou flux vidéo reconnu"
	case in("synology", "qnap", "western digital", "asustor") || has(5000, 5001):
		return "stockage réseau (NAS)", "fabricant ou interface de NAS reconnus"
	case has(631, 9100) || in("brother", "epson", "canon", "hewlett", "hp inc", "lexmark", "kyocera"):
		return "imprimante", "service d'impression ou fabricant d'imprimantes"
	case has(8008, 8009) || in("chromecast", "google"):
		return "téléviseur ou Chromecast", "service de diffusion reconnu"
	case in("sonos", "amazon", "echo"):
		return "enceinte ou assistant vocal", "fabricant reconnu"
	case in("nintendo", "sony interactive", "xbox"):
		return "console de jeux", "fabricant reconnu"
	case in("raspberry"):
		return "mini-ordinateur (Raspberry Pi)", "fabricant reconnu"
	case has(3389, 445, 139) || in("windows"):
		return "ordinateur Windows", "services propres à Windows"
	case has(62078) || in("apple", "iphone", "ipad"):
		return "iPhone, iPad ou Mac", "fabricant Apple ou service de synchronisation"
	case in("samsung", "xiaomi", "huawei", "oneplus", "oppo", "motorola", "honor", "vivo", "realme"):
		return "téléphone ou tablette", "fabricant de téléphones"
	case has(22) || in("linux", "ubuntu", "debian"):
		return "ordinateur ou serveur Linux", "accès SSH ou système Linux"
	case randomMAC(mac):
		return "téléphone ou ordinateur portable", "adresse matérielle masquée pour la vie privée, ce que font les téléphones et portables récents"
	case in("intel", "dell", "lenovo", "asus", "acer", "micro-star", "gigabyte", "realtek", "cimsys"):
		return "ordinateur", "fabricant de cartes réseau d'ordinateurs"
	}
	return "inconnu", "rien ne permet encore de le reconnaître : lancez « Analyser mon réseau », ou regardez son adresse dans la liste des appareils de la box"
}

// randomMAC: locally administered address (bit 0x02 of the first byte).
func randomMAC(m string) bool {
	hw, err := net.ParseMAC(m)
	return err == nil && len(hw) > 0 && hw[0]&2 == 2
}

// routeFile is the kernel's routing table (Linux).
var routeFile = "/proc/net/route"

// DefaultGateway returns the address of the default gateway ("" if unknown).
func DefaultGateway() string {
	f, err := os.Open(routeFile)
	if err != nil {
		return ""
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		x := strings.Fields(s.Text())
		if len(x) > 2 && x[1] == "00000000" {
			b, err := hex.DecodeString(x[2])
			if err == nil && len(b) == 4 {
				return net.IPv4(b[3], b[2], b[1], b[0]).String()
			}
		}
	}
	return ""
}
