package main

import (
	"context"
	"fmt"

	"github.com/jcalabro/atmos/streaming"
)

func main() {
	if err := runFirehoseConsumer("wss://cocoon.hailey.at"); err != nil {
		panic(err)
	}
}

// runFirehoseConsumer is a development consumer: it reads a PDS's
// subscribeRepos stream, prints each commit's repo and each identity event,
// and checks that every create/update op's CID matches the record block the
// commit's CAR carries.
func runFirehoseConsumer(host string) error {
	client, err := streaming.NewClient(streaming.Options{
		URL: host + "/xrpc/com.atproto.sync.subscribeRepos",
	})
	if err != nil {
		return fmt.Errorf("subscribing to firehose failed: %w", err)
	}
	defer client.Close()

	for batch, err := range client.Events(context.TODO()) {
		if err != nil {
			return err
		}
		for _, evt := range batch {
			switch {
			case evt.Commit != nil:
				fmt.Println(evt.Commit.Repo)
				if err := handleRepoCommit(&evt); err != nil {
					return err
				}
			case evt.Identity != nil:
				fmt.Println(evt.Identity.DID, evt.Identity.Handle)
			}
		}
	}
	return nil
}

func handleRepoCommit(evt *streaming.Event) error {
	if evt.Commit.TooBig {
		return nil
	}

	want := make(map[string]string, len(evt.Commit.Ops))
	for _, op := range evt.Commit.Ops {
		if op.CID.HasVal() {
			want[op.Path] = op.CID.Val().Link
		}
	}

	for op, err := range evt.Operations() {
		if err != nil {
			return err
		}
		if op.Action != streaming.ActionCreate && op.Action != streaming.ActionUpdate {
			continue
		}
		path := string(op.Collection) + "/" + string(op.RKey)
		if !op.CID.Defined() || want[path] != op.CID.String() || op.BlockData() == nil {
			return fmt.Errorf("nocid: %s", path)
		}
	}

	return nil
}
