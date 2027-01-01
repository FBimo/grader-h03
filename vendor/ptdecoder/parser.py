"""
Streaming SAX XML Parser module for ptdecoder.
Utilizes Python standard library xml.parsers.expat to selectively parse network topology,
devices, configurations, PDU scenarios, and notes while skipping heavy Base64 image payloads.
"""

from __future__ import annotations
import ipaddress
from datetime import datetime, timezone
import os
from pathlib import Path
from typing import BinaryIO
import xml.parsers.expat

from ptdecoder.crypto import decrypt_pkt
from ptdecoder.models import (
    AclRule,
    Connection,
    Device,
    DhcpPool,
    Interface,
    NatPool,
    NatRule,
    OspfConfig,
    OspfNetwork,
    PduItem,
    PduScenario,
    PktDocument,
    PktMetadata,
    RouterConfig,
    StaticRoute,
    TopologyNote,
    CliInterface,
)


from ptdecoder.exceptions import PktXmlLimitError

HEAVY_UNKNOWN_TAGS = {
    "PIXMAPBANK",
    "PIXMAP",
    "MOVIEBANK",
    "SIMULATIONWORKSPACE",
    "BACKGROUND",
    "BACKGROUNDIMAGE",
    "BACKGROUND_IMAGE",
    "FILE_ENTRY",
    "IOS_IMAGE",
    "DISK_IMAGE",
    "CANVAS_GRAPHICS",
    "DRAWING_LAYER",
    "CUSTOM_ICONS",
    "ICON_BANK",
    "FSM_STATES",
    "SIMULATION_RECORDER",
    "EVENT_LIST",
    "ASSESSMENT",
}


class PacketTracerSaxParser:
    """SAX event handler for streaming Packet Tracer XML parsing with security guards."""

    def __init__(
        self,
        file_name: str | None = None,
        file_size: int | None = None,
        file_mtime: datetime | None = None,
        max_xml_elements: int | None = 500_000,
        max_xml_depth: int | None = 100,
        max_text_length: int | None = 10_000_000,
    ):
        self.file_name = file_name
        self.file_size = file_size
        self.file_mtime = file_mtime
        self.max_xml_elements = max_xml_elements
        self.max_xml_depth = max_xml_depth
        self.max_text_length = max_text_length

        # Parser state & security counters
        self.element_count = 0
        self.skip_depth = 0
        self.current_path: list[str] = []
        self.char_buffer: list[str] = []
        self.current_text_len = 0

        # Document attributes
        self.version = "Unknown"
        self.save_time_unix_ms: int | None = None
        self.save_time: datetime | None = None

        self.devices: list[Device] = []
        self.raw_connections: list[dict[str, str]] = []
        self.notes: list[TopologyNote] = []
        self.scenarios: list[PduScenario] = []

        # Temporary object builder states
        self.cur_device: dict[str, Any] | None = None
        self.cur_port: dict[str, Any] | None = None
        self.cur_cli_lines: list[str] = []
        self.cur_note: dict[str, Any] | None = None
        self.cur_scenario: dict[str, Any] | None = None
        self.cur_pdu: dict[str, Any] | None = None
        self.cur_cable: dict[str, str] | None = None
        self.last_link_type: str = ""

    def start_element(self, name: str, attrs: dict[str, str]) -> None:
        self.element_count += 1
        if self.max_xml_elements is not None and self.element_count > self.max_xml_elements:
            raise PktXmlLimitError(
                f"XML element count ({self.element_count:,}) exceeded safety limit ({self.max_xml_elements:,})."
            )

        self.current_path.append(name)
        if self.max_xml_depth is not None and len(self.current_path) > self.max_xml_depth:
            raise PktXmlLimitError(
                f"XML nesting depth ({len(self.current_path)}) exceeded safety limit ({self.max_xml_depth})."
            )

        self.char_buffer = []
        self.current_text_len = 0

        # Selective skipping of heavy media, binary images, and non-topology workspace payloads.
        # PHYSICALWORKSPACE is skipped except for its NOTES subtree, where Packet Tracer stores workspace notes.
        if (
            name != "PHYSICALWORKSPACE"
            and "PHYSICALWORKSPACE" in self.current_path
            and "NOTES" not in self.current_path
        ):
            self.skip_depth += 1
            return

        if name in HEAVY_UNKNOWN_TAGS:
            self.skip_depth += 1
            return

        if self.skip_depth > 0:
            self.skip_depth += 1
            return

        # Start object builders
        if name == "DEVICE":
            self.cur_device = {
                "name": "",
                "power": True,
                "ref_id": attrs.get("save-ref-id"),
                "model": "",
                "type": "",
                "x": 0.0,
                "y": 0.0,
                "interfaces": [],
                "cli_lines": [],
            }
        elif name == "TYPE" and self.cur_device is not None and self.current_path[-2:] == ["ENGINE", "TYPE"]:
            self.cur_device["model"] = attrs.get("model", "") or self.cur_device["model"]
        elif name == "PORT" and self.cur_device is not None:
            self.cur_port = {
                "name": "",
                "power": True,
                "dhcp_enabled": False,
                "ip": None,
                "subnet_mask": None,
                "default_gateway": None,
                "dns_server": None,
                "dhcp_server_ip": None,
                "mac": None,
                "vlan": None,
                "nat_role": None,
                "is_wireless": False,
                "ssid": None,
                "wifi_channel": None,
                "radio_band": None,
                "wifi_authentication": None,
                "wifi_encryption": None,
            }
        elif name == "CABLE" or name == "CONNECTION":
            self.cur_cable = {"from": "", "from_port": "", "to": "", "to_port": "", "type": self.last_link_type}
        elif name == "NOTE":
            self.cur_note = {"text": "", "x": 0.0, "y": 0.0, "uuid": attrs.get("uuid")}
        elif name == "SCENARIO":
            self.cur_scenario = {"name": attrs.get("name", "Scenario"), "pdus": []}
        elif name == "PDU" and self.cur_scenario is not None and self.current_path[-2:] == ["SCENARIO", "PDU"]:
            self.cur_pdu = {"source": "", "destination": "", "type": "ICMP", "last_status": None}
        elif name == "DESTINATION" and self.cur_pdu is not None:
            if "device" in attrs:
                self.cur_pdu["destination"] = attrs["device"]

    def end_element(self, name: str) -> None:
        if self.skip_depth > 0:
            self.skip_depth -= 1
            if len(self.current_path) > 0:
                self.current_path.pop()
            return

        text = "".join(self.char_buffer).strip()

        # Parse Metadata Timestamps
        if name == "VERSION" and len(self.current_path) == 2:
            self.version = text
        elif name in ("STARTTIME", "DATE_TIME") and text.isdigit():
            # Several timestamps exist (e.g. files bundled with IOS images dated 1993); keep the latest one
            val = int(text)
            val_ms = val if val > 100000000000 else val * 1000
            if val > 1000000000 and (self.save_time_unix_ms is None or val_ms > self.save_time_unix_ms):
                self.save_time_unix_ms = val if val > 100000000000 else val * 1000
                self.save_time = datetime.fromtimestamp(self.save_time_unix_ms / 1000.0, tz=timezone.utc)

        # Device builder populator
        if self.cur_device is not None:
            if name == "NAME" and self.current_path[-2:] == ["ENGINE", "NAME"]:
                self.cur_device["name"] = text
            elif name == "TYPE" and self.current_path[-2:] == ["ENGINE", "TYPE"]:
                self.cur_device["type"] = text
                if "model" in self.current_path:
                    pass
            elif name == "POWER" and self.current_path[-2:] == ["ENGINE", "POWER"]:
                self.cur_device["power"] = text.lower() == "true"
            elif name == "X_COORD" or (name == "X" and "COORD_SETTINGS" in self.current_path):
                try: self.cur_device["x"] = float(text)
                except ValueError: pass
            elif name == "Y_COORD" or (name == "Y" and "COORD_SETTINGS" in self.current_path):
                try: self.cur_device["y"] = float(text)
                except ValueError: pass
            elif name == "SAVE_REF_ID" and text and not self.cur_device["ref_id"]:
                self.cur_device["ref_id"] = text
            elif name == "LINE":
                # Only the running-config is graded; STARTUPCONFIG lines are kept apart as a fallback
                if "STARTUPCONFIG" in self.current_path:
                    self.cur_device.setdefault("startup_lines", []).append(text)
                else:
                    self.cur_device["cli_lines"].append(text)

            # Port builder populator
            if self.cur_port is not None:
                if name == "POWER" and "PORT" in self.current_path:
                    self.cur_port["power"] = text.lower() == "true"
                elif name == "IP" and "PORT" in self.current_path:
                    if text: self.cur_port["ip"] = text
                elif name == "SUBNET" and "PORT" in self.current_path:
                    if text: self.cur_port["subnet_mask"] = text
                elif name == "PORT_GATEWAY" and "PORT" in self.current_path:
                    if text: self.cur_port["default_gateway"] = text
                elif name == "PORT_DNS" and "PORT" in self.current_path:
                    if text: self.cur_port["dns_server"] = text
                elif name == "PORT_DHCP_ENABLE" and "PORT" in self.current_path:
                    self.cur_port["dhcp_enabled"] = text.lower() == "true"
                elif name == "DHCP_SERVER_IP" and "PORT" in self.current_path:
                    if text: self.cur_port["dhcp_server_ip"] = text
                elif name == "MACADDRESS" and "PORT" in self.current_path:
                    if text: self.cur_port["mac"] = text
                elif name == "VLAN" and "PORT" in self.current_path:
                    if text: self.cur_port["vlan"] = text
                elif name == "SSID":
                    self.cur_port["ssid"] = text
                    self.cur_port["is_wireless"] = True
                elif name == "CHANNEL":
                    try: self.cur_port["wifi_channel"] = int(text)
                    except ValueError: pass
                elif name == "RADIO_BAND":
                    self.cur_port["radio_band"] = "5GHz" if text == "1" else "2.4GHz"
                elif name == "AUTHEN_TYPE":
                    auth_map = {"0": "Open", "1": "WEP", "2": "WPA-PSK", "3": "WPA2-PSK", "4": "WPA-Enterprise"}
                    self.cur_port["wifi_authentication"] = auth_map.get(text, text)
                elif name == "ENCRYPT_TYPE":
                    enc_map = {"0": "None", "1": "AES", "2": "TKIP"}
                    self.cur_port["wifi_encryption"] = enc_map.get(text, text)
                elif name == "WEP_KEY" or name == "WPA_EAP_PASSWORD":
                    if text: self.cur_port["wifi_key"] = text

                if name == "PORT":
                    port_name = self.cur_port.get("name") or text
                    if not port_name or port_name == text:
                        # Estimate port name from TYPE / MODEL if name tag absent
                        type_tag = self.current_path[-1]
                        port_name = f"Port_{len(self.cur_device['interfaces'])}"
                    self.cur_port["name"] = port_name
                    self.cur_device["interfaces"].append(self.cur_port)
                    self.cur_port = None

            if name == "DEVICE":
                dev_obj = self._build_device(self.cur_device)
                self.devices.append(dev_obj)
                self.cur_device = None

        # LINK/TYPE (eCopper, eSerial, ...) precedes the CABLE element and is the only type serial links carry
        if name == "TYPE" and self.current_path[-2:] == ["LINK", "TYPE"]:
            self.last_link_type = text

        # Cable / Connection builder populator
        if self.cur_cable is not None:
            if name in ("FROM", "DEV1", "FROM_DEVICE"):
                self.cur_cable["from"] = text
            elif name in ("PORT", "PORT1", "FROM_PORT") and not self.cur_cable["from_port"]:
                self.cur_cable["from_port"] = text
            elif name in ("TO", "DEV2", "TO_DEVICE"):
                self.cur_cable["to"] = text
            elif name in ("PORT", "PORT2", "TO_PORT") and self.cur_cable["from_port"]:
                self.cur_cable["to_port"] = text
            elif name == "TYPE":
                self.cur_cable["type"] = text

            if name in ("CABLE", "CONNECTION"):
                if self.cur_cable["from"] and self.cur_cable["to"]:
                    self.raw_connections.append(self.cur_cable)
                self.cur_cable = None

        # Note builder populator
        if self.cur_note is not None:
            if name == "TEXT": self.cur_note["text"] = text
            elif name == "X":
                try: self.cur_note["x"] = float(text)
                except ValueError: pass
            elif name == "Y":
                try: self.cur_note["y"] = float(text)
                except ValueError: pass
            elif name == "NOTE":
                if self.cur_note["text"]:
                    self.notes.append(TopologyNote(
                        text=self.cur_note["text"],
                        position={"x": self.cur_note["x"], "y": self.cur_note["y"]},
                        uuid=self.cur_note["uuid"]
                    ))
                self.cur_note = None

        # Scenario / PDU builder populator
        if self.cur_scenario is not None:
            if name == "NAME" and self.current_path[-2:] == ["SCENARIO", "NAME"]:
                self.cur_scenario["name"] = text
            elif name == "DESCRIPTION" and self.current_path[-2:] == ["SCENARIO", "DESCRIPTION"]:
                self.cur_scenario["description"] = text

            if self.cur_pdu is not None:
                # Only direct children of the scenario-level PDU; nested PDU elements describe headers
                top = self.current_path[-3:-1] == ["SCENARIO", "PDU"]
                if name == "SOURCE" and top: self.cur_pdu["source"] = text
                elif name == "TYPE" and top: self.cur_pdu["type"] = {"0": "ICMP", "": "ICMP"}.get(text, text)
                elif name in ("LAST_STATUS", "STATUS") and top: self.cur_pdu["last_status"] = text
                elif name == "PDU" and self.current_path[-2:] == ["SCENARIO", "PDU"]:
                    if self.cur_pdu["source"] and self.cur_pdu["destination"]:
                        self.cur_scenario["pdus"].append(self.cur_pdu)
                    self.cur_pdu = None

            if name == "SCENARIO":
                sc_obj = PduScenario(
                    name=self.cur_scenario["name"],
                    description=self.cur_scenario.get("description"),
                    pdus=[]
                )
                # Store raw PDU list to resolve after device building
                sc_obj._raw_pdus = self.cur_scenario["pdus"]  # type: ignore
                self.scenarios.append(sc_obj)
                self.cur_scenario = None

        if len(self.current_path) > 0:
            self.current_path.pop()

    def character_data(self, data: str) -> None:
        if self.skip_depth == 0:
            self.char_buffer.append(data)

    def _build_device(self, raw_dev: dict[str, Any]) -> Device:
        interfaces: list[Interface] = []
        for p in raw_dev["interfaces"]:
            iface = Interface(
                name=p["name"],
                power=p["power"],
                dhcp_enabled=p["dhcp_enabled"],
                ip=p["ip"],
                subnet_mask=p["subnet_mask"],
                default_gateway=p["default_gateway"],
                dns_server=p["dns_server"],
                dhcp_server_ip=p["dhcp_server_ip"],
                mac=p["mac"],
                vlan=p["vlan"],
                nat_role=p["nat_role"],
                is_wireless=p["is_wireless"],
                ssid=p["ssid"],
                wifi_channel=p["wifi_channel"],
                radio_band=p["radio_band"],
                wifi_authentication=p["wifi_authentication"],
                wifi_encryption=p["wifi_encryption"],
            )
            interfaces.append(iface)

        # Parse Router CLI Config lines if present
        lines = raw_dev["cli_lines"] or raw_dev.get("startup_lines") or []
        router_config = self._parse_router_cli(lines) if lines else None

        # Ports carry no name element in the XML. For devices with a running-config, the physical
        # interface blocks appear in the same order as the PORT elements, so borrow their names
        # when the counts match and every IP configured on both sides agrees.
        if router_config and router_config.cli_interfaces:
            physical = [ci for ci in router_config.cli_interfaces
                        if not ci.name.lower().startswith(("vlan", "loopback", "tunnel", "bvi", "dialer", "virtual"))]
            if len(physical) == len(interfaces) and all(
                not (ci.ip and it.ip) or ci.ip == it.ip for ci, it in zip(physical, interfaces)
            ):
                for ci, it in zip(physical, interfaces):
                    it.name = ci.name
                    if ci.nat_role:
                        it.nat_role = ci.nat_role

        dev = Device(
            name=raw_dev["name"],
            power=raw_dev["power"],
            ref_id=raw_dev["ref_id"],
            model=raw_dev["model"],
            type=raw_dev["type"],
            position={"x": raw_dev["x"], "y": raw_dev["y"]},
            interfaces=interfaces,
            router_config=router_config,
        )

        # Back-reference pointer
        for iface in interfaces:
            iface.device = dev

        return dev

    def _parse_router_cli(self, cli_lines: list[str]) -> RouterConfig:
        hostname = None
        dhcp_pools: list[DhcpPool] = []
        ospf_configs: list[OspfConfig] = []
        static_routes: list[StaticRoute] = []
        acls: list[AclRule] = []
        nat_pools: list[NatPool] = []
        nat_rules: list[NatRule] = []
        cli_interfaces: list[CliInterface] = []
        raw_dynamic: list[tuple[str, str | None, bool, str]] = []  # (acl, pool, overload, kind)

        cur_pool: DhcpPool | None = None
        cur_ospf: OspfConfig | None = None
        cur_if: CliInterface | None = None

        for line in cli_lines:
            s_line = line.strip()
            if not s_line:
                continue
            parts = s_line.split()

            # LINE text is stripped of indentation, so sub-mode context ends at "!" or at the next top-level command
            if s_line == "!" or parts[0] in ("interface", "router", "line", "hostname", "access-list", "end") \
                    or s_line.startswith(("ip dhcp pool ", "ip nat pool ", "ip nat inside source ", "ip nat outside source ", "ip route ")):
                cur_pool = None
                cur_ospf = None
                cur_if = None
            if s_line == "!":
                continue

            if parts[0] == "hostname" and len(parts) > 1:
                hostname = parts[1]
            elif parts[0] == "interface" and len(parts) > 1:
                cur_if = CliInterface(name=parts[1])
                cli_interfaces.append(cur_if)
            elif cur_if is not None:
                if parts[:2] == ["ip", "address"] and len(parts) >= 4:
                    cur_if.ip, cur_if.subnet_mask = parts[2], parts[3]
                elif parts[:2] == ["ip", "nat"] and len(parts) >= 3 and parts[2] in ("inside", "outside"):
                    cur_if.nat_role = parts[2]
                elif s_line == "shutdown":
                    cur_if.shutdown = True
            elif s_line.startswith("ip dhcp pool ") and len(parts) >= 4:
                cur_pool = DhcpPool(name=parts[3])
                dhcp_pools.append(cur_pool)
            elif cur_pool is not None:
                if parts[0] == "network" and len(parts) >= 3:
                    cur_pool.network, cur_pool.mask = parts[1], parts[2]
                elif parts[0] == "default-router" and len(parts) >= 2:
                    cur_pool.default_router = parts[1]
                elif parts[0] == "dns-server" and len(parts) >= 2:
                    cur_pool.dns_server = parts[1]
            elif parts[:2] == ["router", "ospf"] and len(parts) >= 3:
                cur_ospf = OspfConfig(process_id=parts[2])
                ospf_configs.append(cur_ospf)
            elif cur_ospf is not None:
                if parts[0] == "router-id" and len(parts) >= 2:
                    cur_ospf.router_id = parts[1]
                elif parts[0] == "network" and len(parts) >= 5 and parts[3] == "area":
                    cur_ospf.networks.append(OspfNetwork(network=parts[1], wildcard_mask=parts[2], area=parts[4]))
            elif s_line.startswith("ip route ") and len(parts) >= 5:
                static_routes.append(StaticRoute(destination_prefix=parts[2], subnet_mask=parts[3], next_hop=parts[4]))
            elif parts[0] == "access-list" and len(parts) >= 4:
                src, wc = parts[3], None
                if src == "host" and len(parts) >= 5:
                    src, wc = parts[4], "0.0.0.0"
                elif src == "any":
                    src, wc = "0.0.0.0", "255.255.255.255"
                elif len(parts) >= 5:
                    wc = parts[4]
                acls.append(AclRule(name_or_number=parts[1], action=parts[2], source=src, source_wildcard=wc))
            elif s_line.startswith("ip nat pool ") and len(parts) >= 6:
                mask = parts[-1]
                if "prefix-length" in parts:
                    plen = int(parts[parts.index("prefix-length") + 1])
                    mask = str(ipaddress.IPv4Network(f"0.0.0.0/{plen}").netmask)
                nat_pools.append(NatPool(name=parts[3], start_ip=parts[4], end_ip=parts[5], netmask=mask))
            elif s_line.startswith("ip nat inside source static ") and len(parts) >= 6:
                nat_rules.append(NatRule(nat_type="static", inside_local=parts[4], inside_global=parts[5]))
            elif s_line.startswith("ip nat inside source list ") and len(parts) >= 8:
                # ip nat inside source list <acl> pool <name> [overload]  |  ... list <acl> interface <if> overload
                overload = parts[-1] == "overload"
                if parts[6] == "pool":
                    raw_dynamic.append((parts[5], parts[7], overload, "pool"))
                else:
                    raw_dynamic.append((parts[5], None, True, "interface"))

        for acl_name, pool_name, overload, kind in raw_dynamic:
            acl = next((a for a in acls if a.name_or_number == acl_name), None)
            pool = next((np for np in nat_pools if np.name == pool_name), None) if pool_name else None
            nat_rules.append(NatRule(
                nat_type="dynamic_pat" if overload else "dynamic_pool",
                acl=acl, pool=pool, overload=overload,
                acl_name=acl_name, pool_name=pool_name,
            ))

        return RouterConfig(
            hostname=hostname,
            running_config_raw="\n".join(cli_lines),
            cli_lines=cli_lines,
            dhcp_pools=dhcp_pools,
            ospf_configs=ospf_configs,
            static_routes=static_routes,
            acls=acls,
            nat_pools=nat_pools,
            nat_rules=nat_rules,
            cli_interfaces=cli_interfaces,
        )


def _resolve_cable_port(dev: Device, port_name: str) -> Interface | None:
    """Find the interface a cable plugs into. Falls back to the first still-unnamed, unconnected
    port (and gives it the cable's port name), which matches end devices whose first port is the NIC."""
    iface = dev.get_interface(port_name) if port_name else None
    if iface is not None:
        return iface
    iface = next((i for i in dev.interfaces if i.connected_device is None and i.name.startswith("Port_")), None)
    if iface is None:
        iface = next((i for i in dev.interfaces if i.connected_device is None), None)
    if iface is not None and port_name and iface.name.startswith("Port_"):
        iface.name = port_name
    return iface


def _resolve_object_graph(handler: PacketTracerSaxParser, metadata: PktMetadata) -> PktDocument:
    """Post-processing step resolving first-class object pointers across devices, connections, and scenarios."""
    device_map: dict[str, Device] = {}
    for dev in handler.devices:
        device_map[dev.name] = dev
        if dev.ref_id:
            device_map[dev.ref_id] = dev

    connections: list[Connection] = []

    # Resolve Connection object graph pointers
    for rc in handler.raw_connections:
        from_dev = device_map.get(rc["from"])
        to_dev = device_map.get(rc["to"])
        if from_dev and to_dev:
            from_iface = _resolve_cable_port(from_dev, rc["from_port"])
            to_iface = _resolve_cable_port(to_dev, rc["to_port"])
            if from_iface and to_iface:
                conn = Connection(
                    from_device=from_dev,
                    from_interface=from_iface,
                    to_device=to_dev,
                    to_interface=to_iface,
                    cable_type=rc.get("type"),
                    from_port_name=rc.get("from_port") or None,
                    to_port_name=rc.get("to_port") or None,
                )
                connections.append(conn)
                from_dev.connections.append(conn)
                to_dev.connections.append(conn)

                # Link symmetric interface cable pointers
                from_iface.connected_device = to_dev
                from_iface.connected_interface = to_iface
                to_iface.connected_device = from_dev
                to_iface.connected_interface = from_iface

    # Resolve PDU scenario object pointers
    for sc in handler.scenarios:
        raw_pdus = getattr(sc, "_raw_pdus", [])
        for rp in raw_pdus:
            src_dev = device_map.get(rp["source"])
            dst_dev = device_map.get(rp["destination"])
            if src_dev and dst_dev:
                sc.pdus.append(PduItem(
                    source_device=src_dev,
                    destination_device=dst_dev,
                    pdu_type=rp.get("type", "ICMP"),
                    last_status=rp.get("last_status")
                ))

    return PktDocument(
        metadata=metadata,
        devices=handler.devices,
        connections=connections,
        notes=handler.notes,
        scenarios=handler.scenarios,
    )


def parse_pkt_stream(
    stream_or_path: str | Path | bytes | BinaryIO,
    file_name: str | None = None,
    max_file_size: int | None = 50_000_000,
    max_uncompressed_bytes: int | None = 100_000_000,
    max_xml_elements: int | None = 500_000,
    max_xml_depth: int | None = 100,
    max_text_length: int | None = 10_000_000,
) -> PktDocument:
    """
    Synchronously decodes and parses a Packet Tracer (.pkt/.pka/.xml) file into a structured PktDocument object.

    Args:
        stream_or_path: Path, bytes, or open BinaryIO stream.
        file_name: Optional file name override.
        max_file_size: Maximum allowed raw input file size in bytes (default: 50MB). Pass None to disable.
        max_uncompressed_bytes: Maximum allowed uncompressed XML size in bytes (default: 100MB). Pass None to disable.
        max_xml_elements: Maximum allowed XML elements (default: 500k). Pass None to disable.
        max_xml_depth: Maximum allowed XML nesting depth (default: 100). Pass None to disable.
        max_text_length: Maximum allowed character data length per node (default: 10MB). Pass None to disable.

    Returns:
        PktDocument instance.
    """
    file_size = None
    file_mtime = None

    if isinstance(stream_or_path, (str, Path)):
        p = Path(stream_or_path)
        file_name = file_name or p.name
        file_size = p.stat().st_size
        file_mtime = datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc)

    xml_bytes = decrypt_pkt(
        stream_or_path,
        max_file_size=max_file_size,
        max_uncompressed_bytes=max_uncompressed_bytes,
    )

    metadata = PktMetadata(
        version="Unknown",
        file_name=file_name,
        file_size=file_size or len(xml_bytes),
        file_mtime=file_mtime,
    )

    handler = PacketTracerSaxParser(
        file_name=file_name,
        file_size=file_size,
        file_mtime=file_mtime,
        max_xml_elements=max_xml_elements,
        max_xml_depth=max_xml_depth,
        max_text_length=max_text_length,
    )
    p = xml.parsers.expat.ParserCreate(encoding="utf-8")
    p.SetParamEntityParsing(xml.parsers.expat.XML_PARAM_ENTITY_PARSING_NEVER)
    p.StartElementHandler = handler.start_element
    p.EndElementHandler = handler.end_element
    p.CharacterDataHandler = handler.character_data

    p.Parse(xml_bytes)

    metadata.version = handler.version
    metadata.save_time = handler.save_time
    metadata.save_time_unix_ms = handler.save_time_unix_ms

    return _resolve_object_graph(handler, metadata)
