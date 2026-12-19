# Importing from NetBox

IP Manager imports three NetBox CSV exports, in this order. Each one is optional.

| File | NetBox page | Becomes |
|---|---|---|
| Prefixes | IPAM › Prefixes | Subnets. Name = description (or role, or the prefix), VLAN from the VLAN column. Nested prefixes become nested subnets |
| IP ranges | IPAM › IP Ranges | The DHCP pool of the subnet the range's mask names (a range written `10.1.255.2/16` goes to `10.1.0.0/16`), or else of the smallest subnet that holds the range |
| IP addresses | IPAM › IP Addresses | Hosts, each in the subnet its mask names (`10.1.9.2/16` goes to `10.1.0.0/16`, even with `10.1.9.0/24` imported), or else in its network. Hostname = first label of the DNS name |

On each page use **Export › All data (CSV)**. Table exports ("Current view") work too, since columns
are matched by name (`address` or `IP Address`, `dns_name` or `DNS Name`, and so on).

Every row goes through the same checks as the add form. A row that fails is skipped and listed with
the reason. Run with **Dry run** first: it reports everything and saves nothing.

- An address without a DNS name is skipped; IP Manager needs a hostname.
- An address outside every imported subnet is skipped, so import prefixes first or add the subnets by hand.
- Addresses inside a DHCP pool are skipped. Move them out of the pool, or leave them to DHCP.
- Rows with status *deprecated* are skipped.
- Tags and the description are kept, as tags and notes. Imported hosts show the source *Import*.
- NetBox has no field for DNS aliases. If you keep them in a custom field, name it `dns_aliases` (or
  `aliases`) and list them separated by commas; the export's `cf_dns_aliases` column becomes the host's
  [aliases](adapters.md#dns-aliases). Like the DNS name, each one keeps only its first label
  (`media.home.arpa` becomes `media`). An alias that clashes with another name is left out and listed
  in the report; the host is imported without it.

## MAC addresses (for reservations)

NetBox keeps MACs on interfaces, not on IP addresses, so the standard IP address export has none.
Without a MAC, a host is imported as **static** (DNS name only). To import **reservations**, add a
`mac_address` column. The easiest way is an export template (Customization › Export Templates, for
IPAM › IP address), then **Export › <your template>** on the IP addresses page:

```
address,dns_name,status,description,mac_address
{% for ip in queryset %}{{ ip.address }},{{ ip.dns_name }},{{ ip.status }},"{{ ip.description }}",{% if ip.assigned_object %}{{ ip.assigned_object.mac_address or '' }}{% endif %}
{% endfor %}
```

On NetBox 4.2 and later, use `ip.assigned_object.primary_mac_address` instead of
`ip.assigned_object.mac_address`. Check the template's output for a few rows before importing.
Hosts with a randomised (private) MAC import fine, but the add form warns about them: the reservation
stops matching once the device changes its MAC.

## Running it

In the app: **Hosts › Import**, choose the files, tick *Dry run*, check the report, then import for real.

On the server:

```sh
ip-manager import-netbox --prefixes prefixes.csv --ranges ranges.csv --addresses ips.csv --dry-run
ip-manager import-netbox --prefixes prefixes.csv --ranges ranges.csv --addresses ips.csv
```

Nothing reaches the router until you apply on the Sync page. Keep the old NetBox sync running until the
first apply from IP Manager has been checked on the router.
