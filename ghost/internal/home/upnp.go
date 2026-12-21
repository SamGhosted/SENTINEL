// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package home

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// UPnP: devices of the home ask the box to open a port from the Internet
// to themselves (a camera, a console, a NAS). The box lists them; GHOST
// reads that list (read-only SOAP calls) and, only when the owner asks,
// removes one forwarding. Only a box at a private address is spoken to.

// Mapping is one port forwarding the box opened.
type Mapping struct {
	External    int    `json:"external_port"`
	Protocol    string `json:"protocol"`
	Internal    string `json:"internal_client"`
	InternalPrt int    `json:"internal_port"`
	Description string `json:"description,omitempty"`
	Enabled     bool   `json:"enabled"`
	Risky       string `json:"risky,omitempty"` // why it is dangerous, in plain French
}

// Gateway is the box found on the network.
type Gateway struct {
	Location string `json:"location"`
	Control  string `json:"control"` // SOAP control URL
	Service  string `json:"service"` // WANIPConnection or WANPPPConnection URN
	Name     string `json:"name,omitempty"`
}

var errNotPrivate = errors.New("home: the box is not at a home network address")

// Discover finds the box with one SSDP search (multicast on the home
// network only) and reads its description.
func Discover(ctx context.Context, wait time.Duration) (*Gateway, error) {
	conn, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	msg := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	if _, err := conn.WriteTo([]byte(msg), dst); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 2048)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return nil, errors.New("aucune box ne répond en UPnP (UPnP désactivé sur la box, ce qui est plus sûr)")
		}
		loc := headerOf(buf[:n], "location")
		if loc == "" {
			continue
		}
		u, err := url.Parse(loc)
		if err != nil || !Private(u.Hostname()) {
			continue
		}
		// The answer must come from the box it names.
		if ua, ok := from.(*net.UDPAddr); !ok || ua.IP.String() != u.Hostname() {
			continue
		}
		return Describe(ctx, loc)
	}
}

func headerOf(b []byte, name string) string {
	for _, l := range strings.Split(string(b), "\r\n") {
		k, v, ok := strings.Cut(l, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

var upnpClient = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// Describe reads the box's description at location and finds its WAN
// connection service.
func Describe(ctx context.Context, location string) (*Gateway, error) {
	u, err := url.Parse(location)
	if err != nil || u.Scheme != "http" || !Private(u.Hostname()) {
		return nil, errNotPrivate
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	resp, err := upnpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var root struct {
		Device descDevice `xml:"device"`
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&root); err != nil {
		return nil, errors.New("description de la box illisible")
	}
	g := &Gateway{Location: location, Name: strings.TrimSpace(root.Device.FriendlyName)}
	var walk func(d descDevice) bool
	walk = func(d descDevice) bool {
		for _, s := range d.Services {
			if strings.Contains(s.Type, ":WANIPConnection:") || strings.Contains(s.Type, ":WANPPPConnection:") {
				c, err := u.Parse(strings.TrimSpace(s.Control))
				if err != nil || c.Host != u.Host {
					continue
				}
				g.Control, g.Service = c.String(), strings.TrimSpace(s.Type)
				return true
			}
		}
		for _, sub := range d.Devices {
			if walk(sub) {
				return true
			}
		}
		return false
	}
	if !walk(root.Device) {
		return nil, errors.New("la box ne publie pas de service de redirection de ports")
	}
	return g, nil
}

type descDevice struct {
	FriendlyName string `xml:"friendlyName"`
	Services     []struct {
		Type    string `xml:"serviceType"`
		Control string `xml:"controlURL"`
	} `xml:"serviceList>service"`
	Devices []descDevice `xml:"deviceList>device"`
}

// soap calls one action of the box's WAN service.
func (g *Gateway) soap(ctx context.Context, action string, args [][2]string) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>`)
	fmt.Fprintf(&b, `<u:%s xmlns:u="%s">`, action, xmlEscape(g.Service))
	for _, a := range args {
		fmt.Fprintf(&b, "<%s>%s</%s>", a[0], xmlEscape(a[1]), a[0])
	}
	fmt.Fprintf(&b, "</u:%s></s:Body></s:Envelope>", action)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.Control, &b)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+g.Service+"#"+action+`"`)
	resp, err := upnpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return nil, errSOAP
	}
	return body, nil
}

var errSOAP = errors.New("la box a refusé la demande")

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// Mappings lists the forwardings (at most 256).
func (g *Gateway) Mappings(ctx context.Context) ([]Mapping, error) {
	var out []Mapping
	for i := 0; i < 256; i++ {
		body, err := g.soap(ctx, "GetGenericPortMappingEntry", [][2]string{{"NewPortMappingIndex", strconv.Itoa(i)}})
		if err != nil {
			if errors.Is(err, errSOAP) {
				break // past the last entry
			}
			return out, err
		}
		var r struct {
			Ext   int    `xml:"Body>GetGenericPortMappingEntryResponse>NewExternalPort"`
			Proto string `xml:"Body>GetGenericPortMappingEntryResponse>NewProtocol"`
			In    int    `xml:"Body>GetGenericPortMappingEntryResponse>NewInternalPort"`
			Cli   string `xml:"Body>GetGenericPortMappingEntryResponse>NewInternalClient"`
			On    string `xml:"Body>GetGenericPortMappingEntryResponse>NewEnabled"`
			Desc  string `xml:"Body>GetGenericPortMappingEntryResponse>NewPortMappingDescription"`
		}
		if err := xml.Unmarshal(body, &r); err != nil || r.Ext == 0 {
			break
		}
		m := Mapping{External: r.Ext, Protocol: strings.ToUpper(r.Proto), Internal: r.Cli, InternalPrt: r.In, Description: r.Desc, Enabled: r.On != "0"}
		m.Risky = RiskOf(m.InternalPrt)
		out = append(out, m)
	}
	return out, nil
}

// Delete removes one forwarding (the owner asked; journaled by the caller).
func (g *Gateway) Delete(ctx context.Context, external int, protocol string) error {
	protocol = strings.ToUpper(protocol)
	if external <= 0 || external > 65535 || (protocol != "TCP" && protocol != "UDP") {
		return errors.New("redirection invalide")
	}
	_, err := g.soap(ctx, "DeletePortMapping", [][2]string{{"NewRemoteHost", ""}, {"NewExternalPort", strconv.Itoa(external)}, {"NewProtocol", protocol}})
	return err
}

// RiskOf says why opening this internal port to the Internet is dangerous.
func RiskOf(port int) string {
	switch port {
	case 22:
		return "accès à distance à une machine (SSH) ouvert à tout Internet"
	case 23, 2323:
		return "accès Telnet, sans chiffrement, très visé par les robots"
	case 3389:
		return "bureau à distance Windows ouvert à Internet : première porte d'entrée des rançongiciels"
	case 445, 139:
		return "partage de fichiers Windows ouvert à Internet"
	case 554, 8554:
		return "flux vidéo d'une caméra visible depuis Internet"
	case 5000, 5001:
		return "interface d'un NAS ouverte à Internet"
	case 80, 8080, 8000, 8081, 443, 8443:
		return "page d'administration d'un appareil peut-être visible depuis Internet"
	case 5900:
		return "prise de contrôle à distance (VNC) ouverte à Internet"
	}
	return ""
}
