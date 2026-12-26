package kmipkit_test

import (
	"fmt"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// encodedQuery is a request message the program wrote.
func encodedQuery(t *testing.T) []byte {
	t.Helper()
	message, err := kmipkit.Encode(kmipkit.Structure(kmipkit.TagRequestMessage,
		kmipkit.Structure(kmipkit.TagRequestHeader,
			kmipkit.Structure(kmipkit.TagProtocolVersion,
				kmipkit.Integer(kmipkit.TagProtocolVersionMajor, 2),
				kmipkit.Integer(kmipkit.TagProtocolVersionMinor, 1)),
			kmipkit.Integer(kmipkit.TagBatchCount, 1)),
		kmipkit.Structure(kmipkit.TagBatchItem,
			kmipkit.Enumeration(kmipkit.TagOperation, kmipkit.OperationQuery),
			kmipkit.Structure(kmipkit.TagRequestPayload))), kmipkit.EncodingTTLV)
	if err != nil {
		t.Fatal(err)
	}
	return message
}

func expectResponse(t *testing.T, answer []byte) {
	t.Helper()
	item, err := kmipkit.Decode(kmipkit.EncodingTTLV, answer)
	expect(t, err == nil && item.Tag == kmipkit.TagResponseMessage, fmt.Sprint(err))
}

func TestAMessageAlreadyEncoded(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, s.options())
	for _, options := range []*kmipkit.CallOptions{nil, {ExchangeTimeout: 30 * time.Second}} {
		answer, err := client.Exchange(ctx, encodedQuery(t), options)
		expect(t, err == nil, fmt.Sprint(err))
		expectResponse(t, answer)
	}
	_, err := client.Exchange(ctx, encodedQuery(t), &kmipkit.CallOptions{ClientCorrelationValue: "order-1"})
	expect(t, kindOf(err) == kmipkit.StatusInvalidRequest, fmt.Sprint(err))
	expect(t, client.SetRequestHook(func(*kmipkit.Item) kmipkit.Verdict { return kmipkit.Refuse("nothing leaves") }) == nil, "a hook")
	_, err = client.Exchange(ctx, encodedQuery(t), nil)
	expect(t, kindOf(err) == kmipkit.StatusRefused, fmt.Sprint(err))
}

func TestAPayloadOfTheProgramForAnOperationOfKMIP(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, s.options())
	answer, err := client.SendOperation(ctx, kmipkit.OperationDiscoverVersions, nil, nil)
	expect(t, err == nil && answer.Child(kmipkit.TagProtocolVersion) != nil, fmt.Sprint(err))

	for _, batch := range []*kmipkit.Batch{kmipkit.NewBatch(), kmipkit.NewBatchOnce()} {
		batch.KeepPayloads = true
		asked, err := batch.AddOperation(kmipkit.OperationDiscoverVersions, nil)
		expect(t, err == nil, fmt.Sprint(err))
		response := &kmipkit.DiscoverVersionsResponse{}
		read := batch.Add(&kmipkit.DiscoverVersionsRequest{}, response)
		results, err := client.SendBatch(ctx, batch)
		expect(t, err == nil && len(response.ProtocolVersions) > 0, fmt.Sprint(err))
		for _, receipt := range []kmipkit.Receipt{asked, read} {
			payload, err := results.Payload(receipt)
			expect(t, err == nil && payload.Child(kmipkit.TagProtocolVersion) != nil, fmt.Sprint(err))
		}
	}

	// One the version of the connection does not have.
	batch := kmipkit.NewBatch()
	_, err = batch.AddOperation(kmipkit.OperationDeactivate, nil)
	expect(t, err == nil, fmt.Sprint(err))
	_, err = client.SendBatch(ctx, batch)
	expect(t, kindOf(err) == kmipkit.StatusInvalidRequest, fmt.Sprint(err))
}
