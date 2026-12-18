package main

import (
	"context"
	"fmt"
	"net"
	"strings"

	kerberos "github.com/TheManticoreProject/Manticore/network/kerberos/v5"
	"github.com/TheManticoreProject/Manticore/network/kerberos/v5/messages"
)

func kerberosCachePath(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("passwordless Kerberos requires KRB5CCNAME")
	}
	if strings.HasPrefix(name, "FILE:") {
		name = strings.TrimPrefix(name, "FILE:")
	} else if colon := strings.IndexByte(name, ':'); colon >= 0 {
		return "", fmt.Errorf("unsupported KRB5CCNAME cache type %q; use FILE:", name[:colon+1])
	}
	if name == "" {
		return "", fmt.Errorf("KRB5CCNAME has an empty cache path")
	}
	return name, nil
}

func matchingRealm(requested, actual string) bool {
	if strings.EqualFold(requested, actual) {
		return true
	}
	short, _, _ := strings.Cut(actual, ".")
	return !strings.Contains(requested, ".") && strings.EqualFold(requested, short)
}

func loadCachedKerberos(req request) (*kerberos.KerberosClient, error) {
	kc := kerberos.NewClient(req.Username, req.Domain, req.KDC)
	if err := kc.LoadTGTFromCCacheFile(req.CCache); err != nil {
		return nil, fmt.Errorf("Kerberos cache: %w", err)
	}
	if !strings.EqualFold(kc.Username(), req.Username) || !matchingRealm(req.Domain, kc.Realm()) {
		return nil, fmt.Errorf("Kerberos cache belongs to %s; requested %s", displayIdentity(kc.Realm()+`\`+kc.Username()), displayIdentity(req.Domain+`\`+req.Username))
	}
	return kc, nil
}

func prepareKerberos(req request, resolver *net.Resolver, spn string, res *result, progress func(string)) (*kerberos.KerberosClient, error) {
	var kc *kerberos.KerberosClient
	var err error
	res.setStage("kerberos_tgt")
	if req.CCache != "" {
		progress(fmt.Sprintf("[*] Loading TGT from %s", req.CCache))
		kc, err = loadCachedKerberos(req)
		if err != nil {
			return nil, err
		}
		configureKerberosTransport(kc, req, resolver)
		progress(fmt.Sprintf("[+] Loaded TGT for %s", displayIdentity(kc.Realm()+`\`+kc.Username())))
	} else {
		realm := req.Domain
		_, host, _ := strings.Cut(spn, "/")
		_, suffix, _ := strings.Cut(host, ".")
		if suffix != "" && matchingRealm(realm, suffix) {
			realm = suffix
		}
		kc = kerberos.NewClient(req.Username, realm, req.KDC).WithPassword(req.Password).WithResolver(resolver)
		configureKerberosTransport(kc, req, resolver)
		progress(fmt.Sprintf("[*] Requesting TGT for %s from KDC %s", displayIdentity(kc.Realm()+`\`+kc.Username()), displayHost(req.KDC)))
		if err := kc.GetTGT(); err != nil {
			return nil, err
		}
		progress(fmt.Sprintf("[+] Obtained TGT for %s", displayIdentity(kc.Realm()+`\`+kc.Username())))
	}
	res.setStage("kerberos_tgs")
	_, host, _ := strings.Cut(spn, "/")
	displaySPN := "cifs/" + displayHost(host)
	progress(fmt.Sprintf("[*] Requesting TGS for %s from KDC %s", displaySPN, displayHost(req.KDC)))
	ticket, raw, key, etype, err := kc.GetTGS(spn, true)
	if err != nil {
		return nil, err
	}
	// Reuse the ticket just obtained when SMB creates its SPNEGO token.
	if err := kc.LoadServiceTicket(&kerberos.ServiceTicket{
		Ticket: ticket, TicketRaw: raw, SessionKey: key, SessionEType: etype,
		SName:  messages.PrincipalName{NameType: messages.NameTypeSRVInst, NameString: strings.SplitN(spn, "/", 2)},
		SRealm: ticket.Realm,
	}); err != nil {
		return nil, err
	}
	progress(fmt.Sprintf("[+] Obtained TGS for %s", displaySPN))
	return kc, nil
}

func configureKerberosTransport(kc *kerberos.KerberosClient, req request, resolver *net.Resolver) {
	kc.WithResolver(resolver)
	if req.Socks != "" {
		kc.WithDialer(func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialTarget(ctx, req, resolver, network, address)
		})
	}
}
