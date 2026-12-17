// Package filetype tells a file's media type from its content. It is a port of
// the parts of the npm package file-type 22.0.1 that the reference PDS uses, so
// that an upload gets the same type on both: the type goes into records, and
// other servers check it against what a lexicon accepts.
//
// file-type reads from a stream whose size it does not know, which limits how
// far it looks. The same limits are here.
//
// file-type is Copyright (c) Sindre Sorhus and has the MIT license; see
// LICENSE-file-type in this directory.
package filetype

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
)

const (
	sampleSize = 4100
	maxSkip    = 16 << 20
	maxReentry = 256
)

// errStop ends detection without a type: the file ends where more was expected,
// or a size in it is out of bounds.
var errStop = errors.New("filetype: not detected")

// Detect returns the media type that the content has the signature of, or "" if
// it has none that is known. Text mostly has none. An error is r's.
func Detect(r io.ReaderAt) (string, error) {
	d := &detector{r: r}
	t, err := d.detect()
	if errors.Is(err, errStop) {
		return "", nil
	}
	return t, err
}

type detector struct {
	r       io.ReaderAt
	pos     int64
	buf     [sampleSize]byte // the bytes at pos, and zeros where there are none
	reentry int
}

// peek fills buf with the next n bytes.
func (d *detector) peek(n int) error {
	clear(d.buf[:])
	_, err := d.r.ReadAt(d.buf[:n], d.pos)
	if err == io.EOF {
		return nil
	}
	return err
}

// read returns the next n bytes and moves past them.
func (d *detector) read(n int) ([]byte, error) {
	b := make([]byte, n)
	if m, err := d.r.ReadAt(b, d.pos); m < n {
		if err == io.EOF {
			return nil, errTruncated
		}
		return nil, err
	}
	d.pos += int64(n)
	return b, nil
}

// skip moves n bytes on. There have to be as many.
func (d *detector) skip(n int64) error {
	if n == 0 {
		return nil
	}
	var b [1]byte
	if m, err := d.r.ReadAt(b[:], d.pos+n-1); m < 1 {
		if err == io.EOF {
			return errTruncated
		}
		return err
	}
	d.pos += n
	return nil
}

func (d *detector) at(offset int, magic string) bool {
	return string(d.buf[offset:offset+len(magic)]) == magic
}

// rule is a signature: magic at offset.
type rule struct {
	mime   string
	offset int
	magics []string
}

func (d *detector) match(rules []rule) string {
	for _, r := range rules {
		for _, m := range r.magics {
			if d.at(r.offset, m) {
				return r.mime
			}
		}
	}
	return ""
}

func (d *detector) detect() (string, error) {
	start := d.pos
	t, err := d.confident()
	if t != "" || err != nil || d.pos != start {
		return t, err
	}
	return d.imprecise()
}

// The order is file-type's. It matters: the first match wins.

var rules1 = []rule{
	{"image/bmp", 0, []string{"BM"}},
	{"audio/vnd.dolby.dd-raw", 0, []string{"\x0b\x77"}},
	{"application/x-apple-diskimage", 0, []string{"\x78\x01"}},
	{"application/x-msdownload", 0, []string{"MZ"}},
}

var rules2 = []rule{
	{"application/postscript", 0, []string{"%!"}},
	{"application/x-compress", 0, []string{"\x1f\xa0", "\x1f\x9d"}},
	{"application/x-cpio", 0, []string{"\xc7\x71"}},
	{"application/x-arj", 0, []string{"\x60\xea"}},
}

var rules3 = []rule{
	{"image/gif", 0, []string{"GIF"}},
	{"image/vnd.ms-photo", 0, []string{"II\xbc"}},
	{"application/gzip", 0, []string{"\x1f\x8b\x08"}},
	{"application/x-bzip2", 0, []string{"BZh"}},
}

var rules4 = []rule{
	{"audio/x-musepack", 0, []string{"MP+"}},
	{"application/x-shockwave-flash", 0, []string{"CWS", "FWS"}},
	{"image/jls", 0, []string{"\xff\xd8\xff\xf7"}},
	{"image/jpeg", 0, []string{"\xff\xd8\xff"}},
	{"application/avro", 0, []string{"Obj\x01"}},
	{"image/flif", 0, []string{"FLIF"}},
	{"image/vnd.adobe.photoshop", 0, []string{"8BPS"}},
	{"audio/x-musepack", 0, []string{"MPCK"}},
	{"audio/aiff", 0, []string{"FORM"}},
	{"image/icns", 0, []string{"icns"}},
}

var rules5 = []rule{
	{"application/zip", 0, []string{
		"PK\x03\x06", "PK\x03\x08", "PK\x05\x04", "PK\x05\x06", "PK\x05\x08", "PK\x07\x04", "PK\x07\x06", "PK\x07\x08"}},
	{"audio/midi", 0, []string{"MThd"}},
	{"font/woff", 0, []string{"wOFF\x00\x01\x00\x00", "wOFFOTTO"}},
	{"font/woff2", 0, []string{"wOF2\x00\x01\x00\x00", "wOF2OTTO"}},
	{"application/vnd.tcpdump.pcap", 0, []string{"\xd4\xc3\xb2\xa1", "\xa1\xb2\xc3\xd4"}},
	{"audio/x-dsf", 0, []string{"DSD "}},
	{"application/lzip", 0, []string{"LZIP"}},
	{"audio/flac", 0, []string{"fLaC"}},
	{"image/bpg", 0, []string{"BPG\xfb"}},
	{"audio/wavpack", 0, []string{"wvpk"}},
	{"application/pdf", 0, []string{"%PDF"}},
	{"application/wasm", 0, []string{"\x00asm"}},
}

var rules6 = []rule{
	{"audio/ape", 0, []string{"MAC "}},
}

var rules7 = []rule{
	{"application/x-sqlite3", 0, []string{"SQLi"}},
	{"application/x-nintendo-nes-rom", 0, []string{"NES\x1a"}},
	{"application/x-google-chrome-extension", 0, []string{"Cr24"}},
	{"application/vnd.ms-cab-compressed", 0, []string{"MSCF", "ISc("}},
	{"application/x-rpm", 0, []string{"\xed\xab\xee\xdb"}},
	{"application/eps", 0, []string{"\xc5\xd0\xd3\xc6"}},
	{"application/zstd", 0, []string{"\x28\xb5\x2f\xfd"}},
	{"application/x-elf", 0, []string{"\x7fELF"}},
	{"application/vnd.ms-outlook", 0, []string{"!BDN"}},
	{"application/vnd.apache.parquet", 0, []string{"PAR1", "PARE"}},
	{"font/collection", 0, []string{"ttcf"}},
	{"application/x-mach-binary", 0, []string{"\xfe\xed\xfa\xce", "\xfe\xed\xfa\xcf", "\xce\xfa\xed\xfe", "\xcf\xfa\xed\xfe"}},
	{"application/x-lz4", 0, []string{"\x04\x22\x4d\x18"}},
	{"application/x-ft-windows-registry-hive", 0, []string{"regf"}},
	{"application/x-spss-sav", 0, []string{"$FL2", "$FL3"}},
	{"font/otf", 0, []string{"OTTO\x00"}},
	{"audio/amr", 0, []string{"#!AMR"}},
	{"application/rtf", 0, []string{`{\rtf`}},
	{"video/x-flv", 0, []string{"FLV\x01"}},
	{"audio/x-it", 0, []string{"IMPM"}},
	{"application/x-lzh-compressed", 2, []string{
		"-lh0-", "-lh1-", "-lh2-", "-lh3-", "-lh4-", "-lh5-", "-lh6-", "-lh7-", "-lzs-", "-lz4-", "-lz5-", "-lhd-"}},
}

var rules8 = []rule{
	{"application/vnd.ms-htmlhelp", 0, []string{"ITSF"}},
}

var rules9 = []rule{
	{"application/vnd.rn-realmedia", 0, []string{".RMF"}},
	{"application/x-ft-draco", 0, []string{"DRACO"}},
	{"application/x-xz", 0, []string{"\xfd7zXZ\x00"}},
	{"application/xml", 0, []string{"<?xml "}},
	{"application/x-7z-compressed", 0, []string{"7z\xbc\xaf\x27\x1c"}},
	{"application/x-rar-compressed", 0, []string{"Rar!\x1a\x07\x00", "Rar!\x1a\x07\x01"}},
	{"model/stl", 0, []string{"solid "}},
}

var rules10 = []rule{
	{"application/x-cpio", 0, []string{"070707"}},
	{"application/x-blender", 0, []string{"BLENDER"}},
}

var rules11 = []rule{
	{"text/vtt", 0, []string{"WEBVTT\n", "WEBVTT\r", "WEBVTT\t", "WEBVTT ", "WEBVTT\x00"}},
}

var rules12 = []rule{
	{"application/vnd.apache.arrow.file", 0, []string{"ARROW1\x00\x00"}},
	{"model/gltf-binary", 0, []string{"glTF\x02\x00\x00\x00"}},
	{"video/quicktime", 4, []string{"free", "mdat", "moov", "wide"}},
	{"image/x-olympus-orf", 0, []string{"IIRO\x08\x00\x00\x00\x18"}},
	{"image/x-xcf", 0, []string{"gimp xcf "}},
}

var rules13 = []rule{
	{"application/x-ms-regedit", 0, []string{"REGEDIT4\r\n"}},
}

var rules14 = []rule{
	{"image/x-panasonic-rw2", 0, []string{"IIU\x00\x18\x00\x00\x00\x88\xe7\x74\xd8"}},
}

var rules15 = []rule{
	{"image/ktx", 0, []string{"\xabKTX 11\xbb\r\n\x1a\n"}},
	{"application/x-mie", 0, []string{"\x7e\x10\x04\x000MIE", "\x7e\x18\x04\x000MIE"}},
	{"application/x-esri-shape", 2, []string{"\x27\x0a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"}},
	{"image/j2c", 0, []string{"\xff\x4f\xff\x51"}},
}

var rules16 = []rule{
	{"image/jxl", 0, []string{"\xff\x0a", "\x00\x00\x00\x0cJXL \r\n\x87\n"}},
}

// These look at the first 256 bytes.
var rules17 = []rule{
	{"application/vnd.iccprofile", 36, []string{"acsp"}},
}

var rules18 = []rule{
	{"text/vcard", 0, []string{"BEGIN:VCARD"}},
	{"text/calendar", 0, []string{"BEGIN:VCALENDAR"}},
	{"image/x-fujifilm-raf", 0, []string{"FUJIFILMCCD-RAW"}},
	{"audio/x-xm", 0, []string{"Extended Module:"}},
	{"audio/x-voc", 0, []string{"Creative Voice File"}},
}

var rules19 = []rule{
	{"application/mxf", 0, []string{"\x06\x0e\x2b\x34\x02\x05\x01\x01\x0d\x01\x02\x01\x01\x02"}},
	{"audio/x-s3m", 44, []string{"SCRM"}},
}

var rules20 = []rule{
	{"application/x-mobipocket-ebook", 60, []string{"BOOKMOBI"}},
	{"application/dicom", 128, []string{"DICM"}},
	{"application/x-ms-shortcut", 0, []string{"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"}},
	{"application/x-ft-apple.alias", 0, []string{"book\x00\x00\x00\x00mark\x00\x00\x00\x00"}},
	{"application/x-ft-fbx", 0, []string{"Kaydara FBX Binary  \x00"}},
}

var rules21 = []rule{
	{"application/x-indesign", 0, []string{"\x06\x06\xed\xf5\xd8\x1d\x46\xe5\xbd\x31\xef\xe7\xfe\x74\xb7\x1d"}},
	{"application/x-jmp-data", 0, []string{
		"\xff\xff\x00\x00\x07\x00\x00\x00\x04\x00\x00\x00\x01\x00\x01\x00",
		"\x00\x00\xff\xff\x00\x00\x00\x07\x00\x00\x00\x04\x00\x01\x00\x01"}},
}

var impreciseRules = []rule{
	{"video/mpeg", 0, []string{"\x00\x00\x01\xba", "\x00\x00\x01\xb3"}},
	{"font/ttf", 0, []string{"\x00\x01\x00\x00\x00"}},
	{"image/x-icon", 0, []string{"\x00\x00\x01\x00", "\x00\x00\x02\x00"}},
}

// utf16 encodes ASCII.
func utf16(s string, order binary.ByteOrder) string {
	b := make([]byte, 0, 2*len(s))
	for _, c := range []byte(s) {
		var u [2]byte
		order.PutUint16(u[:], uint16(c))
		b = append(b, u[:]...)
	}
	return string(b)
}

// confident looks for signatures that leave little doubt.
func (d *detector) confident() (string, error) {
	if err := d.peek(32); err != nil {
		return "", err
	}
	if t := d.match(rules1); t != "" {
		return t, nil
	}
	if d.at(0, "%!PS-Adobe-") && d.at(14, " EPSF-") {
		return "application/eps", nil
	}
	if t := d.match(rules2); t != "" {
		return t, nil
	}
	if d.at(0, "\xef\xbb\xbf") { // a UTF-8 byte order mark
		if d.reentry >= maxReentry {
			return "", errStop
		}
		d.reentry++
		d.pos += 3
		return d.confident()
	}
	if t := d.match(rules3); t != "" {
		return t, nil
	}
	if d.at(0, "ID3") {
		return d.afterID3()
	}
	if t := d.match(rules4); t != "" {
		return t, nil
	}
	if d.at(0, "PK\x03\x04") {
		return d.zip()
	}
	if d.at(0, "OggS") {
		return d.ogg()
	}
	if t := d.match(rules5); t != "" {
		return t, nil
	}
	if d.at(0, "II") || d.at(0, "MM") {
		if t, err := d.tiff(); t != "" || err != nil {
			return t, err
		}
	}
	if t := d.match(rules6); t != "" {
		return t, nil
	}
	if d.at(0, "\x1a\x45\xdf\xa3") {
		return d.ebml()
	}
	if t := d.match(rules7); t != "" {
		return t, nil
	}
	if d.at(0, "\x00\x00\x01\xba") { // MPEG program stream
		if d.buf[4]&0xf1 == 0x21 {
			return "video/MP1S", nil
		}
		if d.buf[4]&0xc4 == 0x44 {
			return "video/MP2P", nil
		}
	}
	if t := d.match(rules8); t != "" {
		return t, nil
	}
	if d.at(0, "\xca\xfe\xba\xbe") {
		// A Java class or a universal Mach-O binary: one has its version
		// here, the other a number of architectures.
		if n := binary.BigEndian.Uint32(d.buf[4:]); n > 0 && n <= 30 {
			return "application/x-mach-binary", nil
		}
		if binary.BigEndian.Uint16(d.buf[6:]) > 30 {
			return "application/java-vm", nil
		}
	}
	if t := d.match(rules9); t != "" {
		return t, nil
	}
	if d.at(0, "AC") && isDigits(d.buf[2:6]) {
		if v, _ := strconv.Atoi(string(d.buf[2:6])); v >= 1000 && v <= 1050 {
			return "image/vnd.dwg", nil
		}
	}
	if t := d.match(rules10); t != "" {
		return t, nil
	}
	if d.at(0, "!<arch>") {
		if err := d.skip(8); err != nil {
			return "", err
		}
		name, err := d.read(13)
		if err != nil {
			return "", err
		}
		if string(name) == "debian-binary" {
			return "application/x-deb", nil
		}
		return "application/x-unix-archive", nil
	}
	if t := d.match(rules11); t != "" {
		return t, nil
	}
	if d.at(0, "\x89PNG\r\n\x1a\n") {
		return d.png()
	}
	if t := d.match(rules12); t != "" {
		return t, nil
	}
	if d.at(4, "ftyp") && d.buf[8]&0x60 != 0 {
		return isoMedia(string(d.buf[8:12])), nil
	}
	if t := d.match(rules13); t != "" {
		return t, nil
	}
	if d.at(0, "RIFF") {
		for kind, t := range map[string]string{"WEBP": "image/webp", "AVI": "video/vnd.avi", "WAVE": "audio/wav", "QLCM": "audio/qcelp"} {
			if d.at(8, kind) {
				return t, nil
			}
		}
	}
	if t := d.match(rules14); t != "" {
		return t, nil
	}
	if d.at(0, "\x30\x26\xb2\x75\x8e\x66\xcf\x11\xa6\xd9") {
		return d.asf()
	}
	if t := d.match(rules15); t != "" {
		return t, nil
	}
	if d.at(0, "\x00\x00\x00\x0cjP  \r\n\x87\n") { // JPEG 2000
		if err := d.skip(20); err != nil {
			return "", err
		}
		kind, err := d.read(4)
		if err != nil {
			return "", err
		}
		return map[string]string{"jp2 ": "image/jp2", "jpx ": "image/jpx", "jpm ": "image/jpm", "mjp2": "image/mj2"}[string(kind)], nil
	}
	if t := d.match(rules16); t != "" {
		return t, nil
	}
	if d.at(0, "\xfe\xff") { // a UTF-16 byte order mark, big-endian
		if d.at(2, utf16("<?xml ", binary.BigEndian)) {
			return "application/xml", nil
		}
		return "", nil
	}
	if d.at(0, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
		return "application/x-cfb", nil
	}

	if err := d.peek(256); err != nil {
		return "", err
	}
	if t := d.match(rules17); t != "" {
		return t, nil
	}
	if d.at(7, "**ACE") && d.at(12, "**") {
		return "application/x-ace-compressed", nil
	}
	if t := d.match(rules18); t != "" {
		return t, nil
	}
	if d.at(0, "\x04\x00\x00\x00") && d.isASAR() {
		return "application/x-asar", nil
	}
	if t := d.match(rules19); t != "" {
		return t, nil
	}
	// MPEG-2 transport stream, with packets of 188 or 192 bytes.
	if d.buf[0] == 0x47 && d.buf[188] == 0x47 || d.buf[4] == 0x47 && d.buf[196] == 0x47 {
		return "video/mp2t", nil
	}
	if t := d.match(rules20); t != "" {
		return t, nil
	}
	if d.at(34, "LP") && (d.at(8, "\x00\x00\x01") || d.at(8, "\x01\x00\x02") || d.at(8, "\x02\x00\x02")) {
		return "application/vnd.ms-fontobject", nil
	}
	if t := d.match(rules21); t != "" {
		return t, nil
	}

	if err := d.peek(512); err != nil {
		return "", err
	}
	if d.at(257, "ustar") && (d.buf[262] == 0 || d.buf[262] == ' ') || d.at(257, "\x00\x00\x00\x00\x00\x00") && d.isTar() {
		return "application/x-tar", nil
	}
	if d.at(0, "\xff\xfe") { // a UTF-16 byte order mark, little-endian
		switch le := binary.LittleEndian; {
		case d.at(2, utf16("<?xml ", le)):
			return "application/xml", nil
		case d.at(2, "\xff\x0e"+utf16("SketchUp Model", le)):
			return "application/vnd.sketchup.skp", nil
		case d.at(2, utf16("Windows Registry Editor Version 5.00\r\n", le)):
			return "application/x-ms-regedit", nil
		}
		return "", nil
	}
	if d.at(0, "-----BEGIN PGP MESSAGE-----") {
		return "application/pgp-encrypted", nil
	}
	return "", nil
}

// imprecise looks for signatures that other files can have by chance.
func (d *detector) imprecise() (string, error) {
	if err := d.peek(8); err != nil {
		return "", err
	}
	if t := d.match(impreciseRules); t != "" {
		return t, nil
	}
	if d.buf[0] == 0xff && d.buf[1]&0xe0 == 0xe0 { // MPEG audio sync word
		if d.buf[1]&0x16 == 0x10 {
			return "audio/aac", nil
		}
		if d.buf[1]&0x06 != 0 {
			return "audio/mpeg", nil
		}
	}
	return "", nil
}

func isDigits(b []byte) bool {
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isoMedia(brand string) string {
	brand = strings.TrimSpace(strings.Replace(brand, "\x00", " ", 1))
	switch brand {
	case "avif", "avis":
		return "image/avif"
	case "mif1":
		return "image/heif"
	case "msf1":
		return "image/heif-sequence"
	case "heic", "heix":
		return "image/heic"
	case "hevc", "hevx":
		return "image/heic-sequence"
	case "qt":
		return "video/quicktime"
	case "M4V", "M4VH", "M4VP":
		return "video/x-m4v"
	case "M4B", "F4A", "F4B":
		return "audio/mp4"
	case "M4A":
		return "audio/x-m4a"
	case "crx":
		return "image/x-canon-cr3"
	}
	switch {
	case strings.HasPrefix(brand, "3g2"):
		return "video/3gpp2"
	case strings.HasPrefix(brand, "3g"):
		return "video/3gpp"
	}
	return "video/mp4"
}

// afterID3 detects what follows an ID3 tag, which is in front of other formats
// than MP3 too.
func (d *detector) afterID3() (string, error) {
	if err := d.skip(6); err != nil {
		return "", err
	}
	b, err := d.read(4)
	if err != nil {
		return "", err
	}
	n := int64(b[3]&0x7f) | int64(b[2]&0x7f)<<7 | int64(b[1]&0x7f)<<14 | int64(b[0]&0x7f)<<21
	if d.pos+n > maxSkip || d.reentry >= maxReentry {
		return "", errStop
	}
	if err := d.skip(n); err != nil {
		return "", err
	}
	d.reentry++
	return d.detect()
}

func (d *detector) ogg() (string, error) {
	if err := d.skip(28); err != nil {
		return "", err
	}
	b, err := d.read(8)
	if err != nil {
		return "", err
	}
	for _, codec := range []struct{ magic, mime string }{
		{"OpusHead", "audio/ogg; codecs=opus"},
		{"\x80theora", "video/ogg"},
		{"\x01video\x00", "video/ogg"},
		{"\x7fFLAC", "audio/ogg"},
		{"Speex  ", "audio/ogg"},
		{"\x01vorbis", "audio/ogg"},
	} {
		if bytes.HasPrefix(b, []byte(codec.magic)) {
			return codec.mime, nil
		}
	}
	return "application/ogg", nil
}

// tiff tells camera formats that are TIFF files from others. It returns "" if
// the file is not a TIFF after all.
func (d *detector) tiff() (string, error) {
	const mime = "image/tiff"
	var order binary.ByteOrder = binary.LittleEndian
	if d.buf[0] == 'M' {
		order = binary.BigEndian
	}
	switch order.Uint16(d.buf[2:]) {
	case 43: // BigTIFF
		return mime, nil
	case 42:
	default:
		return "", nil
	}
	directory := order.Uint32(d.buf[4:])
	if directory >= 6 && d.at(8, "CR") {
		return "image/x-canon-cr2", nil
	}
	if directory >= 8 {
		a, b := order.Uint16(d.buf[8:]), order.Uint16(d.buf[10:])
		if a == 0x1c && b == 0xfe || a == 0x1f && b == 0x0b {
			return "image/x-nikon-nef", nil
		}
	}
	if directory > 1<<20 {
		return mime, nil
	}
	if err := d.skip(int64(directory)); err != nil {
		return "", err
	}
	b, err := d.read(2)
	if err != nil {
		return "", err
	}
	tags := order.Uint16(b)
	if tags > 512 {
		return mime, nil
	}
	for range tags {
		b, err := d.read(12)
		if err != nil {
			return "", err
		}
		switch order.Uint16(b) {
		case 50341:
			return "image/x-sony-arw", nil
		case 50706:
			return "image/x-adobe-dng", nil
		}
	}
	return mime, nil
}

// ebml tells WebM from Matroska.
func (d *detector) ebml() (string, error) {
	// field reads a variable-length number: the leading zeros of the first
	// byte tell its length.
	field := func() ([]byte, error) {
		if err := d.peek(1); err != nil {
			return nil, err
		}
		n := 1
		for mask := byte(0x80); mask != 0 && d.buf[0]&mask == 0; mask >>= 1 {
			n++
		}
		return d.read(n)
	}
	number := func(b []byte) (n int64) {
		for _, c := range b {
			n = n<<8 | int64(c)
		}
		return n
	}
	element := func() (id, size int64, err error) {
		b, err := field()
		if err != nil {
			return 0, 0, err
		}
		if len(b) > 6 {
			return 0, 0, errStop
		}
		l, err := field()
		if err != nil {
			return 0, 0, err
		}
		l[0] ^= 0x80 >> (len(l) - 1)
		return number(b), number(l[len(l)-min(6, len(l)):]), nil
	}

	_, size, err := element()
	if err != nil {
		return "", err
	}
	start := d.pos
	for range min(size, 256) {
		if d.pos-start > maxSkip {
			return "", errStop
		}
		id, size, err := element()
		if err != nil {
			return "", err
		}
		if id == 0x4282 { // DocType
			if size > 64 {
				return "", errStop
			}
			b, err := d.read(int(size))
			if err != nil {
				return "", err
			}
			b, _, _ = bytes.Cut(b, []byte{0})
			switch string(b) {
			case "webm":
				return "video/webm", nil
			case "matroska":
				return "video/matroska", nil
			}
			return "", errStop
		}
		if size > 1<<20 {
			return "", errStop
		}
		if err := d.skip(size); err != nil {
			return "", err
		}
	}
	return "", errStop
}

// png tells an animated PNG by the acTL chunk before the image data.
func (d *detector) png() (string, error) {
	const png, maxChunk = "image/png", 1 << 20
	if err := d.skip(8); err != nil {
		return "", err
	}
	start, seenHeader := d.pos, false
	for range 512 {
		if d.pos-start > maxSkip {
			break
		}
		b, err := d.read(8)
		if err != nil {
			return "", err
		}
		size, kind := int64(int32(binary.BigEndian.Uint32(b))), string(b[4:])
		if size < 0 {
			return "", errStop
		}
		switch kind {
		case "IHDR":
			if size != 13 {
				return "", errStop
			}
			seenHeader = true
		case "IDAT":
			return png, nil
		case "acTL":
			return "image/apng", nil
		}
		if !seenHeader && kind != "CgBI" {
			return "", errStop
		}
		if size > maxChunk {
			if seenHeader && kind[0]&0x20 != 0 { // a chunk that decoders may ignore
				return png, nil
			}
			return "", errStop
		}
		if err := d.skip(size + 4); err != nil {
			return "", err
		}
	}
	return png, nil
}

// asf tells audio from video by the type of the first stream.
func (d *detector) asf() (string, error) {
	if err := d.skip(30); err != nil {
		return "", err
	}
	start := d.pos
	for range 512 {
		if d.pos-start > maxSkip {
			break
		}
		b, err := d.read(24)
		if err != nil {
			return "", err
		}
		size := binary.LittleEndian.Uint64(b[16:])
		if size < 24 {
			return "", errStop
		}
		if string(b[:16]) == "\x91\x07\xdc\xb7\xb7\xa9\xcf\x11\x8e\xe6\x00\xc0\x0c\x20\x53\x65" {
			kind, err := d.read(16)
			if err != nil {
				return "", err
			}
			switch string(kind) {
			case "\x40\x9e\x69\xf8\x4d\x5b\xcf\x11\xa8\xfd\x00\x80\x5f\x5c\x44\x2b":
				return "audio/x-ms-asf", nil
			case "\xc0\xef\x19\xbc\x4d\x5b\xcf\x11\xa8\xfd\x00\x80\x5f\x5c\x44\x2b":
				return "video/x-ms-asf", nil
			}
			break
		}
		if size-24 > 1<<20 {
			return "", errStop
		}
		if err := d.skip(int64(size - 24)); err != nil {
			return "", err
		}
	}
	return "application/vnd.ms-asf", nil
}

// isASAR reports whether the JSON header of an Electron archive is at hand.
func (d *detector) isASAR() bool {
	size := binary.LittleEndian.Uint32(d.buf[12:])
	if size <= 12 || size > sampleSize-16 {
		return false
	}
	var header struct{ Files any }
	return json.Unmarshal(d.buf[16:16+size], &header) == nil && header.Files != nil
}

// isTar reports whether the header's checksum is right.
func (d *detector) isTar() bool {
	field, _, _ := strings.Cut(string(d.buf[148:154]), "\x00")
	field = strings.TrimSpace(field)
	if i := strings.IndexFunc(field, func(r rune) bool { return r < '0' || r > '7' }); i >= 0 {
		field = field[:i]
	}
	want, err := strconv.ParseInt(field, 8, 64)
	if err != nil {
		return false
	}
	sum := int64(8 * ' ')
	for i, c := range d.buf[:512] {
		if i < 148 || i >= 156 {
			sum += int64(c)
		}
	}
	return sum == want
}
