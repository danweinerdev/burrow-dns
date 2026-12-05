# Elasticsearch setup for Burrow

**Burrow never calls any of these APIs.** The server only sends
`POST <url>/<data_stream>/_bulk` with `create` operations. It never creates or
changes templates, ILM policies, indices or data streams. You apply the two
files here once, by hand, before (or after) first start.

Files:

- `ilm-policy.json`: roll over at 7 days or 10 GB per primary shard, delete after 30 days.
- `index-template.json`: composable template for the data stream pattern
  `logs-burrowdns-*` (covers the default `logs-burrowdns-default`). It
  maps the event fields and points at the ILM policy `burrowdns-30d`.

If you change `export.elasticsearch.data_stream` to a name outside
`logs-burrowdns-*`, edit `index_patterns` to match.

## Why priority 200

Elasticsearch ships a built-in `logs` template for `logs-*-*` with priority
100. Both patterns match `logs-burrowdns-default`, and the one with the
higher priority wins outright (templates are not merged). The template here
uses 200 so it, not the built-in one, applies. Without that, the field types
and lifecycle below would be ignored. Two templates with overlapping patterns
and the same priority are rejected.

The mapping is `dynamic: strict`, so a document with an unexpected field is
rejected instead of getting a guessed type. The server writes exactly the
fields listed in the template. Types: `@timestamp` date, `client.ip` ip,
`latency_ms` float, everything else keyword. `answers` is keyword because it
holds IPs, names and TXT text.

## Apply

Use an admin credential for these two calls (not the writer key). Adjust the
URL, and add `--cacert` or `-u` as needed.

```sh
ES=https://es.lan:9200

curl -sS -X PUT "$ES/_ilm/policy/burrowdns-30d" \
  -H 'Content-Type: application/json' -u elastic \
  --data-binary @ilm-policy.json

curl -sS -X PUT "$ES/_index_template/burrowdns" \
  -H 'Content-Type: application/json' -u elastic \
  --data-binary @index-template.json
```

Both return `{"acknowledged":true}`. The data stream itself is created
automatically by the first bulk write; the writer role below allows that.

To change retention later, edit the policy and PUT it again. Existing
backing indices pick up the new policy.

## Writer role and API key

The server needs only `create_doc` on the data stream, plus `auto_configure`
if you want it to create the stream on first write (omit it if you create the
stream yourself with `PUT _data_stream/logs-burrowdns-default`).

```sh
curl -sS -X PUT "$ES/_security/role/burrowdns_writer" \
  -H 'Content-Type: application/json' -u elastic -d '{
  "indices": [
    {
      "names": ["logs-burrowdns-default"],
      "privileges": ["create_doc", "auto_configure"]
    }
  ]
}'

curl -sS -X POST "$ES/_security/api_key" \
  -H 'Content-Type: application/json' -u elastic -d '{
  "name": "burrowdns-dns-a",
  "role_descriptors": {
    "burrowdns_writer": {
      "indices": [
        { "names": ["logs-burrowdns-default"],
          "privileges": ["create_doc", "auto_configure"] }
      ]
    }
  }
}'
```

The response has an `encoded` field. Put that value, alone, in the file named
by `api_key_file` (for example `/etc/burrowdns/secrets/es.key`, mode 0640,
group `burrowdns`). Use one key per instance if you want to revoke them
separately. Basic auth works too: set `username` and `password_file` instead
(exactly one auth method).

## Kibana data view

1. Stack Management, Data Views, Create data view.
2. Name: `burrowdns`. Index pattern: `logs-burrowdns-*`.
3. Timestamp field: `@timestamp`. Save.
4. Open Discover on this data view. Useful fields: `query.name`,
   `client.name`, `client.ip`, `action`, `block_source`, `instance`.

Examples: top blocked names (`action : "blocked"`, break down by
`query.name`), or what one device did (`client.name : "kitchen-tv"`).

Per-name and per-client views exist only here; InfluxDB holds aggregates.
