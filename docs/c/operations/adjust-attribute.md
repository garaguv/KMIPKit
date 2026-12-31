# Adjust Attribute (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The server does the sum, so two programs that count on the same object
do not overwrite each other, as they would reading and then setting.
Numbers, intervals and dates are incremented and decremented; a number
or a Boolean is negated. One the object does not have counts as zero, or
false.

The amount is of the type of the attribute: *Integer*, *Long Integer*, *Big
Integer*, *Interval*, *Date Time* or *Date Time Extended*. A Date Time is
moved by seconds, and a Date Time Extended by microseconds; a server may
want an Interval to move a date.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_adjust_attribute` |
| Request | `kmip_adjust_attribute_request` |
| Response | `kmip_adjust_attribute_response` |

<!-- /generated -->

## Basic example

Adds 30 days to the *Protection Period* of a key. The amount has the type of
the attribute, here an interval in seconds.

```c
kmip_item *period = kmip_item_attribute_reference(KMIP_TAG_PROTECTION_PERIOD);
kmip_item *month = kmip_item_interval(KMIP_TAG_ADJUSTMENT_VALUE, 30 * 24 * 60 * 60);
kmip_adjust_attribute_request request = KMIP_ADJUST_ATTRIBUTE_REQUEST_INIT;
request.unique_identifier.text = key;
request.attribute_reference = period;
request.adjustment_type = KMIP_ADJUSTMENT_TYPE_INCREMENT;
request.adjustment_value = month;
kmip_adjust_attribute_response adjusted = KMIP_ADJUST_ATTRIBUTE_RESPONSE_INIT;
if (kmip_adjust_attribute(client, &request, &adjusted, &error) == KMIP_STATUS_OK) {
    printf("%s: 30 days more\n", adjusted.unique_identifier.text);
}
kmip_response_free(&adjusted);
kmip_item_free(month);
kmip_item_free(period);
```

## Advanced example

Takes some days off the *Protection Period* and reads what is left. The
answer of *Adjust Attribute* does not have the new value, so it is asked for
in the same message.

```c
static kmip_status shorten(kmip_client *client, const char *key, uint32_t days,
                           kmip_error **error)
{
    kmip_item *period = kmip_item_attribute_reference(KMIP_TAG_PROTECTION_PERIOD);
    kmip_item *amount = kmip_item_interval(KMIP_TAG_ADJUSTMENT_VALUE, days * 24 * 60 * 60);
    kmip_adjust_attribute_request adjust = KMIP_ADJUST_ATTRIBUTE_REQUEST_INIT;
    adjust.unique_identifier.text = key;
    adjust.attribute_reference = period;
    adjust.adjustment_type = KMIP_ADJUSTMENT_TYPE_DECREMENT;
    adjust.adjustment_value = amount;

    const kmip_item *const wanted[] = {period};
    kmip_get_attributes_request get = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    get.unique_identifier.text = key;
    get.attribute_references.items = wanted;
    get.attribute_references.count = 1;

    kmip_batch *batch = kmip_batch_new(client);
    kmip_batch_results *results = NULL;
    size_t adjusted = 0, read = 0;
    kmip_status status = kmip_batch_add_adjust_attribute(batch, &adjust, &adjusted, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_add_get_attributes(batch, &get, &read, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_send(batch, &results, error);
    }

    kmip_adjust_attribute_response done = KMIP_ADJUST_ATTRIBUTE_RESPONSE_INIT;
    kmip_get_attributes_response now = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_get_adjust_attribute(results, adjusted, &done, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_get_get_attributes(results, read, &now, error);
    }
    uint32_t left = 0;
    if (status == KMIP_STATUS_OK &&
        kmip_item_get_interval(kmip_attributes_get(now.attributes, KMIP_TAG_PROTECTION_PERIOD),
                               &left)) {
        printf("%s: %lu days left\n", key, (unsigned long)left / (24 * 60 * 60));
    }
    kmip_response_free(&now);
    kmip_response_free(&done);
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    kmip_item_free(amount);
    kmip_item_free(period);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object to adjust. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `attribute_reference` | `const kmip_item *` | **Required.** *Attribute Reference*: the attribute to adjust. An item with tag `KMIP_TAG_ATTRIBUTE_REFERENCE`. |
| `adjustment_type` | `uint32_t` | **Required.** *Adjustment Type*: what to do to the value. Values of `AdjustmentType`. |
| `adjustment_value` | `const kmip_item *` | *Adjustment Value*: by how much (one, if absent). An item with tag `KMIP_TAG_ADJUSTMENT_VALUE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server refuses.
- **The attribute is not a number, an interval, a date or a Boolean**, or is read-only.
- **None of the servers tested carried it out**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9, PQCToday KMIP 0.17.0 and keytend-kmip-server 0.10.0-rc.1 refused it, and PyKMIP 0.11.0 cannot read it.

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
