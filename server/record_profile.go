package server

import (
	"context"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/jcalabro/atmos/cbor"
)

// upgradeProfileBlobs gives the avatar and banner of a profile that is about
// to be replaced today's blob form, if they have the old {"cid", "mimeType"}
// one. Profiles from 2023 still hold it, and clients send it back when they
// edit such a profile. Any other new record with an old blob is refused.
func (s *Server) upgradeProfileBlobs(ctx context.Context, did, collection, rkey string, record *lexdata.Object) error {
	if collection != "app.bsky.actor.profile" {
		return nil
	}
	for _, field := range []string{"avatar", "banner"} {
		v, _ := record.Get(field)
		blob, _ := v.(*lexdata.Object)
		if blob == nil || len(blob.Fields) != 2 {
			continue
		}
		text, _ := blob.Get("cid")
		mime, _ := blob.Get("mimeType")
		str, ok := text.(string)
		if _, isText := mime.(string); !ok || !isText || !lexdata.ValidCIDString(str) {
			continue
		}
		c, err := cbor.ParseCIDString(str)
		if err != nil || c.Codec() != cbor.CodecRaw {
			continue
		}
		var n int64
		if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM records WHERE did = ? AND nsid = ? AND rkey = ?", nil, did, collection, rkey).Scan(&n).Error; err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		size, err := s.storedBlobSize(ctx, did, c)
		if err != nil {
			return err
		}
		record.Set(field, &lexdata.Object{Fields: []lexdata.Field{
			{Key: "$type", Value: "blob"}, {Key: "mimeType", Value: mime}, {Key: "ref", Value: lexdata.CIDLink(c)}, {Key: "size", Value: size},
		}})
	}
	return nil
}

func (s *Server) storedBlobSize(ctx context.Context, did string, c cbor.CID) (int64, error) {
	var rows []struct{ Size *int64 }
	if err := s.db.Raw(ctx, "SELECT size FROM blobs WHERE did = ? AND cid = ? LIMIT 1", nil, did, c.Bytes()).Scan(&rows).Error; err != nil {
		return 0, err
	}
	if len(rows) == 1 && rows[0].Size != nil {
		return *rows[0].Size, nil
	}
	if len(rows) == 1 {
		// Uploaded before sizes were recorded.
		data, ok, err := s.readBlobBytes(ctx, did, cidutil.KeyOf(c))
		if err != nil || ok {
			return int64(len(data)), err
		}
	}
	return 0, lexdata.InputError("Blob not found")
}
