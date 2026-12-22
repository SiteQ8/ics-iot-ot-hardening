# Firewall rules

The rules are written from the zone plan, so the plan and the firewall say the same.

```bash
# The default Purdue plan with an industrial DMZ
ics-harden network --cidr 10.100.0.0/16 --format iptables > ics-zones.sh
ics-harden network --cidr 10.100.0.0/16 --format nftables > ics-zones.nft
ics-harden network --cidr 10.100.0.0/16 --format asa > ics-zones.txt

# Your own zones and conduits
cp examples/zones.example.yml zones.yml
ics-harden network --zones zones.yml --format nftables > ics-zones.nft
```

The same plan can be edited on the Network page of the dashboard, which also exports the zones file.

Before the rules go to a firewall:

1. Read the review that comes with the plan. It names conduits that go around the DMZ, skip a level or carry a fieldbus protocol across the DMZ.
2. Compare the conduits with what the plant really uses. A capture from a span port and `ics-monitor` show the flows the plan does not allow.
3. Load the rules in a maintenance window, with the operators present and the old configuration at hand.
