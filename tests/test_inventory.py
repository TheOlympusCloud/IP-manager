def add_host(inv, subnet, hostname, ip):
    host, problems = inv.save_host({"hostname": hostname, "subnet_id": subnet["id"], "ip": ip, "type": "static"})
    assert host, problems
    return host


def subnet_of_host(inv, hostname):
    return next(h["subnet_id"] for h in inv.hosts() if h["hostname"] == hostname)


def test_a_new_child_takes_its_hosts_and_gives_them_back_when_deleted(inv, servers):
    add_host(inv, servers, "nas", "10.0.10.10")
    add_host(inv, servers, "web", "10.0.10.100")
    low, problems = inv.save_subnet({"name": "Low", "cidr": "10.0.10.0/26"})
    assert low, problems
    assert subnet_of_host(inv, "nas") == low["id"]
    assert subnet_of_host(inv, "web") == servers["id"]

    assert inv.delete_subnet(low["id"]) is None
    assert subnet_of_host(inv, "nas") == servers["id"]
    assert inv.delete_subnet(servers["id"]) == "Move or delete its 2 host(s) first."


def test_editing_a_child_moves_hosts_between_it_and_its_parent(inv, servers):
    low, _ = inv.save_subnet({"name": "Low", "cidr": "10.0.10.0/26"})
    add_host(inv, low, "nas", "10.0.10.10")
    add_host(inv, low, "tv", "10.0.10.40")
    low, problems = inv.save_subnet({**low, "vlan": "", "cidr": "10.0.10.0/27"}, low["id"])
    assert low, problems
    assert (subnet_of_host(inv, "nas"), subnet_of_host(inv, "tv")) == (low["id"], servers["id"])
