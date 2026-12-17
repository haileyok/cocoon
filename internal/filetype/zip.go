package filetype

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const (
	maxZipEntries   = 1024
	maxZipEntrySize = 1 << 20
	descriptorSize  = 16
	descriptorMagic = "PK\x07\x08"
)

// errTruncated is an errStop because the file ends.
var errTruncated = fmt.Errorf("%w: end of file", errStop)

const openXML = "application/vnd.openxmlformats-officedocument."

// zipMimes are the types that a ZIP file can name for itself.
var zipMimes = map[string]string{
	"application/epub+zip":                                     "",
	"application/vnd.oasis.opendocument.text":                  "",
	"application/vnd.oasis.opendocument.text-template":         "",
	"application/vnd.oasis.opendocument.spreadsheet":           "",
	"application/vnd.oasis.opendocument.spreadsheet-template":  "",
	"application/vnd.oasis.opendocument.presentation":          "",
	"application/vnd.oasis.opendocument.presentation-template": "",
	"application/vnd.oasis.opendocument.graphics":              "",
	"application/vnd.oasis.opendocument.graphics-template":     "",
	openXML + "presentationml.slideshow":                       "",
	openXML + "presentationml.template":                        "",
	openXML + "presentationml.presentation":                    "",
	openXML + "spreadsheetml.sheet":                            "",
	openXML + "spreadsheetml.template":                         "",
	openXML + "wordprocessingml.document":                      "",
	openXML + "wordprocessingml.template":                      "",
	"application/vnd.ms-excel.sheet.macroenabled":              "application/vnd.ms-excel.sheet.macroenabled.12",
	"application/vnd.ms-excel.template.macroenabled":           "application/vnd.ms-excel.template.macroenabled.12",
	"application/vnd.ms-powerpoint.slideshow.macroenabled":     "application/vnd.ms-powerpoint.slideshow.macroenabled.12",
	"application/vnd.ms-powerpoint.template.macroenabled":      "application/vnd.ms-powerpoint.template.macroenabled.12",
	"application/vnd.ms-powerpoint.presentation.macroenabled":  "application/vnd.ms-powerpoint.presentation.macroenabled.12",
	"application/vnd.ms-word.document.macroenabled":            "application/vnd.ms-word.document.macroenabled.12",
	"application/vnd.ms-word.template.macroenabledtemplate":    "application/vnd.ms-word.template.macroenabled.12",
	"application/vnd.ms-visio.drawing":                         "application/vnd.visio",
	"application/vnd.ms-package.3dmanufacturing-3dmodel+xml":   "model/3mf",
}

func zipMime(declared string) string {
	declared = strings.ToLower(declared)
	if t, ok := zipMimes[declared]; ok {
		if t == "" {
			return declared
		}
		return t
	}
	return ""
}

var androidCode = regexp.MustCompile(`classes[0-9]*\.dex`)

// zipScan is what the entries so far have told.
type zipScan struct {
	mime string

	contentTypes                         bool // Office Open XML's [Content_Types].xml
	word, presentation, spreadsheet, cad bool

	document, masterSlide, tables, calculation bool // iWork
}

// zip tells the formats that are ZIP files from a plain one. It reads the
// entries from the front, as it would from a stream.
func (d *detector) zip() (string, error) {
	var s zipScan
	err := d.zipEntries(&s)
	if err != nil && !errors.Is(err, errStop) {
		return "", err
	}
	if s.mime == "" && !s.contentTypes && errors.Is(err, errTruncated) {
		s.mime = s.office()
	}
	if s.mime == "" && s.document && (s.masterSlide || s.tables || s.calculation) {
		s.mime = s.iWork()
	}
	if s.mime == "" {
		s.mime = "application/zip"
	}
	return s.mime, nil
}

// office guesses from the names of directories.
func (s *zipScan) office() string {
	switch {
	case s.word:
		return openXML + "wordprocessingml.document"
	case s.presentation:
		return openXML + "presentationml.presentation"
	case s.spreadsheet:
		return openXML + "spreadsheetml.sheet"
	case s.cad:
		return "model/3mf"
	}
	return ""
}

func (s *zipScan) iWork() string {
	switch {
	case s.masterSlide:
		return "application/vnd.apple.keynote"
	case s.tables:
		return "application/vnd.apple.numbers"
	}
	return "application/vnd.apple.pages"
}

func (s *zipScan) name(name string) {
	s.word = s.word || strings.HasPrefix(name, "word/")
	s.presentation = s.presentation || strings.HasPrefix(name, "ppt/")
	s.spreadsheet = s.spreadsheet || strings.HasPrefix(name, "xl/")
	s.cad = s.cad || strings.HasPrefix(name, "3D/") && strings.HasSuffix(name, ".model")
	s.document = s.document || name == "Index/Document.iwa"
	s.masterSlide = s.masterSlide || strings.HasPrefix(name, "Index/MasterSlide")
	s.tables = s.tables || strings.HasPrefix(name, "Index/Tables/")
	s.calculation = s.calculation || name == "Index/CalculationEngine.iwa"
}

// zipEntries goes through the entries until one settles the type.
func (d *detector) zipEntries(s *zipScan) error {
	end := d.pos + maxSkip
	for n := 1; ; n++ {
		if d.pos > end {
			return errStop
		}
		signature, err := d.read(4)
		if err != nil {
			return err
		}
		switch string(signature) {
		case "PK\x03\x04":
		case "PK\x01\x02": // the central directory: no more entries
			return nil
		default:
			return errStop
		}
		h, err := d.read(26)
		if err != nil {
			return err
		}
		le := binary.LittleEndian
		b, err := d.read(int(le.Uint16(h[22:])))
		if err != nil {
			return err
		}
		if n > maxZipEntries {
			return errStop
		}
		name := string(b)
		e := zipEntry{
			descriptor: h[2]&8 != 0,
			method:     le.Uint16(h[4:]),
			size:       int64(le.Uint32(h[14:])),
			extra:      int64(le.Uint16(h[24:])),
			end:        end,
		}
		readable := e.size <= maxZipEntrySize && le.Uint32(h[18:]) <= maxZipEntrySize

		s.name(name)
		switch {
		case s.document && (s.masterSlide || s.tables):
			s.mime = s.iWork()
			return nil
		case name == "META-INF/mozilla.rsa":
			s.mime = "application/x-xpinstall"
			return nil
		case name == "META-INF/MANIFEST.MF":
			s.mime = "application/java-archive"
			return nil
		case androidCode.MatchString(name):
			s.mime = "application/vnd.android.package-archive"
			return nil
		case name == "mimetype" && readable:
			content, err := d.zipContent(e)
			s.mime = zipMime(strings.TrimSpace(strings.TrimPrefix(string(content), "\ufeff")))
			return err
		case name == "[Content_Types].xml":
			s.contentTypes = true
			if readable {
				content, err := d.zipContent(e)
				s.mime = zipMime(officeMain(string(content)))
				return err
			}
		}

		if err := d.toZipContent(&e); err != nil {
			return err
		}
		if e.size > maxZipEntrySize {
			return errStop
		}
		if err := d.skip(e.size); err != nil {
			return err
		}
		if e.descriptor {
			b, err := d.read(descriptorSize)
			if err != nil {
				return err
			}
			if string(b[:4]) != descriptorMagic {
				return errStop
			}
		}
	}
}

// officeMain finds the type of the main part in [Content_Types].xml.
func officeMain(xml string) string {
	before, _, ok := strings.Cut(xml, `.main+xml"`)
	if !ok {
		const model = "application/vnd.ms-package.3dmanufacturing-3dmodel+xml"
		if strings.Contains(xml, `ContentType="`+model+`"`) {
			return model
		}
		return ""
	}
	return before[strings.LastIndexByte(before, '"')+1:]
}

type zipEntry struct {
	method     uint16
	size       int64
	descriptor bool  // the size may be behind the content, not in front
	extra      int64 // bytes between the name and the content
	end        int64 // where the search for a descriptor ends
}

// toZipContent moves to the entry's content and finds its size.
func (d *detector) toZipContent(e *zipEntry) error {
	if err := d.skip(e.extra); err != nil {
		return err
	}
	if !e.descriptor || e.size != 0 {
		return nil
	}
	var err error
	e.size, err = d.findDescriptor(min(maxZipEntrySize, e.end-d.pos))
	return err
}

func (d *detector) zipContent(e zipEntry) ([]byte, error) {
	if err := d.toZipContent(&e); err != nil {
		return nil, err
	}
	content, err := d.read(int(e.size))
	if err != nil {
		return nil, err
	}
	switch e.method {
	case 0:
		return content, nil
	case 8:
	default:
		return nil, errStop
	}
	content, err = io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(content)), maxZipEntrySize+1))
	if err != nil || len(content) > maxZipEntrySize {
		return nil, errStop
	}
	return content, nil
}

// findDescriptor returns how many bytes there are in front of the descriptor
// that follows an entry's content: the first that gives that number. Without
// one the content is the rest of the file. It looks no further than limit.
func (d *detector) findDescriptor(limit int64) (int64, error) {
	b := make([]byte, 32<<10)
	for from := int64(0); ; from += int64(len(b)) - (descriptorSize - 1) {
		n, err := d.r.ReadAt(b, d.pos+from)
		if err != nil && err != io.EOF {
			return 0, err
		}
		for i := 0; i+descriptorSize <= n; i++ {
			next := bytes.Index(b[i:n-descriptorSize+len(descriptorMagic)], []byte(descriptorMagic))
			if next < 0 {
				break
			}
			i += next
			if size := from + int64(i); int64(binary.LittleEndian.Uint32(b[i+8:])) == size {
				return within(size, limit)
			}
		}
		if n < len(b) {
			return within(from+int64(n), limit)
		}
		if size := from + int64(n) - (descriptorSize - 1); size > limit {
			return 0, errStop
		}
	}
}

func within(size, limit int64) (int64, error) {
	if size > limit {
		return 0, errStop
	}
	return size, nil
}
