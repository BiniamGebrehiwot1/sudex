package main

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// A minimal LDAPv3 client for exactly one operation: an anonymous, base-object
// search of the RootDSE. Active Directory (and any LDAPv3 server) answers it
// without a bind, and it says what the server is: the domain it serves, its DNS
// host name, its functional levels and whether it is a global catalog. The agent
// stays stdlib-only, so the few BER encodings this needs are written out here
// rather than pulling in an LDAP module.

// BER / LDAP tags used by the RootDSE search (RFC 4511).
const (
	berBoolean     = 0x01
	berInteger     = 0x02
	berOctetString = 0x04
	berEnumerated  = 0x0a
	berSequence    = 0x30
	berSet         = 0x31

	ldapUnbindRequest  = 0x42 // [APPLICATION 2] primitive (NULL)
	ldapSearchRequest  = 0x63 // [APPLICATION 3] constructed
	ldapSearchResEntry = 0x64 // [APPLICATION 4] constructed
	ldapSearchResDone  = 0x65 // [APPLICATION 5] constructed
	ldapSearchResRef   = 0x73 // [APPLICATION 19] constructed
	ldapFilterPresent  = 0x87 // [7] primitive: (attr=*)
)

// maxLDAPMessage bounds one response message. A RootDSE is a few KB; anything
// far larger is not a directory answering a RootDSE query.
const maxLDAPMessage = 1 << 20

// rootDSEAttrs are the RootDSE attributes the collector asks for. AD returns the
// operational ones only when they are named.
var rootDSEAttrs = []string{
	"defaultNamingContext", "rootDomainNamingContext", "configurationNamingContext",
	"schemaNamingContext", "namingContexts", "dnsHostName", "serverName",
	"ldapServiceName", "dsServiceName", "domainFunctionality", "forestFunctionality",
	"domainControllerFunctionality", "isGlobalCatalogReady", "isSynchronized",
	"supportedLDAPVersion", "supportedSASLMechanisms", "supportedCapabilities",
	"vendorName", "vendorVersion", "currentTime",
}

// berLength encodes a BER definite length.
func berLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for v := n; v > 0; v >>= 8 {
		b = append([]byte{byte(v)}, b...)
	}
	return append([]byte{0x80 | byte(len(b))}, b...)
}

// berTLV encodes one tag-length-value element.
func berTLV(tag byte, val []byte) []byte {
	out := append([]byte{tag}, berLength(len(val))...)
	return append(out, val...)
}

// berUint encodes a non-negative integer (INTEGER or ENUMERATED) in its minimal
// two's-complement form.
func berUint(tag byte, v int) []byte {
	var b []byte
	for x := v; x > 0; x >>= 8 {
		b = append([]byte{byte(x)}, b...)
	}
	if len(b) == 0 || b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return berTLV(tag, b)
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// rootDSESearch builds the LDAPMessage for a base-object search of the empty DN
// with the filter (objectClass=*), returning attrs.
func rootDSESearch(msgID int, attrs []string, timeLimit int) []byte {
	var al []byte
	for _, a := range attrs {
		al = append(al, berTLV(berOctetString, []byte(a))...)
	}
	search := concat(
		berTLV(berOctetString, nil),    // baseObject: "" (the RootDSE)
		berUint(berEnumerated, 0),      // scope: baseObject
		berUint(berEnumerated, 0),      // derefAliases: neverDerefAliases
		berUint(berInteger, 0),         // sizeLimit: none
		berUint(berInteger, timeLimit), // timeLimit, seconds
		berTLV(berBoolean, []byte{0}),  // typesOnly: false
		berTLV(ldapFilterPresent, []byte("objectClass")),
		berTLV(berSequence, al),
	)
	return berTLV(berSequence, concat(berUint(berInteger, msgID), berTLV(ldapSearchRequest, search)))
}

// unbindRequest builds the LDAPMessage that politely ends the session.
func unbindRequest(msgID int) []byte {
	return berTLV(berSequence, concat(berUint(berInteger, msgID), []byte{ldapUnbindRequest, 0x00}))
}

// readTLV reads one complete BER element from r and returns its tag and value.
func readTLV(r *bufio.Reader, max int) (tag byte, val []byte, err error) {
	if tag, err = r.ReadByte(); err != nil {
		return 0, nil, err
	}
	if tag&0x1f == 0x1f {
		return 0, nil, errors.New("ldap: multi-byte tags are not supported")
	}
	lb, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	n := int(lb)
	if lb&0x80 != 0 {
		k := int(lb & 0x7f)
		if k == 0 || k > 4 {
			return 0, nil, errors.New("ldap: unsupported length encoding")
		}
		n = 0
		for i := 0; i < k; i++ {
			b, err := r.ReadByte()
			if err != nil {
				return 0, nil, err
			}
			n = n<<8 | int(b)
		}
	}
	if n > max {
		return 0, nil, fmt.Errorf("ldap: message of %d bytes exceeds the %d byte limit", n, max)
	}
	val = make([]byte, n)
	if _, err = io.ReadFull(r, val); err != nil {
		return 0, nil, err
	}
	return tag, val, nil
}

// splitTLV parses the first BER element of b and returns it and the remainder.
func splitTLV(b []byte) (tag byte, val, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errors.New("ldap: truncated element")
	}
	tag = b[0]
	if tag&0x1f == 0x1f {
		return 0, nil, nil, errors.New("ldap: multi-byte tags are not supported")
	}
	n, i := int(b[1]), 2
	if b[1]&0x80 != 0 {
		k := int(b[1] & 0x7f)
		if k == 0 || k > 4 || len(b) < 2+k {
			return 0, nil, nil, errors.New("ldap: bad length")
		}
		n = 0
		for _, x := range b[2 : 2+k] {
			n = n<<8 | int(x)
		}
		i = 2 + k
	}
	if n < 0 || len(b)-i < n {
		return 0, nil, nil, errors.New("ldap: truncated element")
	}
	return tag, b[i : i+n], b[i+n:], nil
}

// berInt decodes an INTEGER/ENUMERATED value of at most 4 bytes.
func berInt(b []byte) (int, error) {
	if len(b) == 0 || len(b) > 4 {
		return 0, errors.New("ldap: bad integer")
	}
	v := int(int8(b[0])) // sign-extend the first byte
	for _, x := range b[1:] {
		v = v<<8 | int(x)
	}
	return v, nil
}

// parseSearchEntry decodes a SearchResultEntry body into attribute -> values.
func parseSearchEntry(body []byte, into map[string][]string) error {
	tag, _, rest, err := splitTLV(body) // objectName
	if err != nil || tag != berOctetString {
		return errors.New("ldap: bad entry name")
	}
	tag, list, _, err := splitTLV(rest)
	if err != nil || tag != berSequence {
		return errors.New("ldap: bad attribute list")
	}
	for len(list) > 0 {
		var attr []byte
		if tag, attr, list, err = splitTLV(list); err != nil || tag != berSequence {
			return errors.New("ldap: bad attribute")
		}
		tag, name, vrest, err := splitTLV(attr)
		if err != nil || tag != berOctetString {
			return errors.New("ldap: bad attribute type")
		}
		tag, set, _, err := splitTLV(vrest)
		if err != nil || tag != berSet {
			return errors.New("ldap: bad attribute values")
		}
		vals := []string{}
		for len(set) > 0 {
			var v []byte
			if tag, v, set, err = splitTLV(set); err != nil || tag != berOctetString {
				return errors.New("ldap: bad attribute value")
			}
			vals = append(vals, string(v))
		}
		into[string(name)] = append(into[string(name)], vals...)
	}
	return nil
}

// parseResultDone decodes an LDAPResult and returns an error for a non-success code.
func parseResultDone(body []byte) error {
	tag, code, rest, err := splitTLV(body)
	if err != nil || tag != berEnumerated {
		return errors.New("ldap: bad result code")
	}
	rc, err := berInt(code)
	if err != nil {
		return err
	}
	if rc == 0 {
		return nil
	}
	msg := ""
	if _, _, rest, err = splitTLV(rest); err == nil { // matchedDN
		if _, diag, _, err := splitTLV(rest); err == nil {
			msg = string(diag)
		}
	}
	return fmt.Errorf("ldap: search failed with result code %d %s", rc, msg)
}

// queryRootDSE dials addr (TLS when useTLS), runs the anonymous RootDSE search
// and returns the attributes. The whole exchange is bounded by timeout. TLS skips
// certificate verification: the RootDSE is public and the point is to read it,
// not to trust the server.
func queryRootDSE(addr string, useTLS bool, timeout time.Duration) (map[string][]string, error) {
	d := net.Dialer{Timeout: timeout}
	var (
		conn net.Conn
		err  error
	)
	if useTLS {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // reading the public RootDSE
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	secs := int(timeout / time.Second)
	if secs < 1 {
		secs = 1
	}
	if _, err := conn.Write(rootDSESearch(1, rootDSEAttrs, secs)); err != nil {
		return nil, err
	}
	r := bufio.NewReader(conn)
	attrs := map[string][]string{}
	for {
		tag, msg, err := readTLV(r, maxLDAPMessage)
		if err != nil {
			return nil, err
		}
		if tag != berSequence {
			return nil, errors.New("ldap: response is not an LDAPMessage")
		}
		tag, _, rest, err := splitTLV(msg) // messageID
		if err != nil || tag != berInteger {
			return nil, errors.New("ldap: bad message id")
		}
		op, body, _, err := splitTLV(rest)
		if err != nil {
			return nil, err
		}
		switch op {
		case ldapSearchResEntry:
			if err := parseSearchEntry(body, attrs); err != nil {
				return nil, err
			}
		case ldapSearchResRef:
			// A referral for the RootDSE is not expected; ignore it.
		case ldapSearchResDone:
			_, _ = conn.Write(unbindRequest(2))
			if err := parseResultDone(body); err != nil {
				return nil, err
			}
			if len(attrs) == 0 {
				return nil, errors.New("ldap: the server returned an empty RootDSE")
			}
			return attrs, nil
		default:
			return nil, fmt.Errorf("ldap: unexpected response op 0x%02x", op)
		}
	}
}
