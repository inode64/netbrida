package mcpserver

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// prompt is a short procedure a client can start from, read only: it names the tools to call in order.
type prompt struct {
	text                     func(arguments map[string]string) string
	name, title, description string
	arguments                []*mcp.PromptArgument
}

func argument(name, description string, required bool) *mcp.PromptArgument {
	definition := new(mcp.PromptArgument)
	definition.Name, definition.Description, definition.Required = name, description, required

	return definition
}

func prompts() []prompt {
	return []prompt{portDown(), maintenanceWindow(), upsReview(), serverDown(), radioLinkCheck(), lanProblem()}
}

func portDown() prompt {
	return prompt{
		name: "port_down", title: "Port down",
		description: "Find out, read only, why a switch port is down or failing.",
		arguments: []*mcp.PromptArgument{
			argument("device", "Switch name, as list_devices shows it.", true),
			argument("port", "Exact SNMP ifName or numeric ifIndex.", true),
		},
		text: func(arguments map[string]string) string {
			return fmt.Sprintf("Port %[2]s of switch %[1]s is down or failing. Find out why, read only, "+
				"changing nothing:\n"+
				"1. switch_diagnose_port on %[1]s with port %[2]s and interval 30s: state, speed, "+
				"error growth, VLAN, LLDP, learned MACs, PoE and optics in one reading. "+
				"Use the exact SNMP ifName or ifIndex. Treat unavailable sections as missing evidence.\n"+
				"2. network_locate with the MAC of the expected device to check where it is now.\n"+
				"End with the likely cause and what to check on site.", arguments["device"],
				arguments["port"])
		},
	}
}

func maintenanceWindow() prompt {
	return prompt{
		name: "maintenance_window", title: "Maintenance window",
		description: "Before maintenance: a fresh backup, the clock drift and the uptime of each device.",
		arguments: []*mcp.PromptArgument{
			argument("devices", "Device names separated by commas (default every device you may read).", false),
		},
		text: func(arguments map[string]string) string {
			devices := strings.TrimSpace(arguments["devices"])
			if devices == "" {
				devices = "every device list_devices shows"
			}

			return "Prepare a maintenance window on " + devices + ", read only:\n" +
				"1. network_fleet with those devices: which answer, uptime and alarms.\n" +
				"2. With backup access, the backup tool of each device type (such as switch_backup), so " +
				"that a copy taken now can be restored; note each file name. Without it, say which devices " +
				"have no fresh backup.\n" +
				"3. The clock tool of each device type (such as switch_clock): how far each clock is " +
				"from this host's, which matters to read logs during the window.\n" +
				"4. The uptime tool of each device type, for those network_fleet could not tell.\n" +
				"End with one table: device, backup file, clock drift, uptime, and anything to fix " +
				"before starting."
		},
	}
}

func upsReview() prompt {
	return prompt{
		name: "ups_review", title: "UPS review",
		description: "Review a UPS card, read only: alarms, battery, recent events and clock.",
		arguments:   []*mcp.PromptArgument{argument("device", "UPS name, as list_devices shows it.", true)},
		text: func(arguments map[string]string) string {
			return fmt.Sprintf("Review the UPS %[1]s, read only:\n"+
				"1. network_fleet with devices %[1]s: PowerNet-MIB and UPS-MIB alarms, on battery or on "+
				"line, battery to replace.\n"+
				"2. ups_info on %[1]s: card name, uptime and firmware versions.\n"+
				"3. With backup access, ups_download on %[1]s of event.txt, which no tool shows: tell the user "+
				"the file it created in the backups directory of the host that runs netbrida, and ask for the "+
				"last power failures, self-tests and their result, battery replacement and card restarts in it.\n"+
				"4. ups_clock on %[1]s: whether the times of those events can be trusted.\n"+
				"End with the state of the battery, the events that matter and what to do.",
				arguments["device"])
		},
	}
}

func serverDown() prompt {
	return prompt{
		name: "server_down", title: "Server down",
		description: "Find out, read only, why a server with a BMC does not answer: power, events, sensors, " +
			"its switch port and the UPS that feeds it.",
		arguments: []*mcp.PromptArgument{
			argument("bmc", "BMC of the server, as list_devices shows it.", true),
			argument("mac", "MAC address of the server's network card, to find its switch port.", false),
			argument("ups", "UPS that feeds the server, as list_devices shows it.", false),
		},
		text: func(arguments map[string]string) string {
			port := "5. network_locate with the MAC address of the server's network card, if the user " +
				"knows it: the switch port, its state and speed; then switch_errors with interval 30s on " +
				"that switch.\n"
			if mac := strings.TrimSpace(arguments["mac"]); mac != "" {
				port = "5. network_locate with mac " + mac + ": the switch port of the server, its state and " +
					"speed; then switch_errors with interval 30s on that switch: whether the link loses " +
					"frames.\n"
			}

			power := "6. network_fleet with type ups: whether any UPS is on battery or has an alarm.\n"
			if name := strings.TrimSpace(arguments["ups"]); name != "" {
				power = "6. ups_status on " + name + ": on line or on battery, load, runtime and alarms.\n"
			}

			return fmt.Sprintf("The server of BMC %[1]s does not answer. Find out why, read only, changing "+
				"nothing:\n"+
				"1. network_check with devices %[1]s: whether the BMC itself answers; if not, the whole "+
				"machine or its management network is out, so go to step 5.\n"+
				"2. bmc_power on %[1]s: whether the server is on.\n"+
				"3. bmc_events on %[1]s with limit 30: the last power, temperature, fan, memory or power "+
				"supply events, and when.\n"+
				"4. bmc_sensors on %[1]s: temperatures beyond their warning, stopped fans, a power supply "+
				"or redundancy not OK, or a chassis intrusion.\n"+
				port+power+
				"End with the likely cause and the next step; do not turn the server on or restart it "+
				"without asking.", arguments["bmc"])
		},
	}
}

func radioLinkCheck() prompt {
	return prompt{
		name: "radio_link_check", title: "Radio link check",
		description: "Check a point-to-point radio link, read only: both ends of airOS, and the switch ports " +
			"and PoE that feed them.",
		arguments: []*mcp.PromptArgument{
			argument("near", "Radio at this end, as list_devices shows it.", true),
			argument("far", "Radio at the other end.", true),
		},
		text: func(arguments map[string]string) string {
			return fmt.Sprintf("Check the radio link between %[1]s and %[2]s, read only:\n"+
				"1. radio_link on %[1]s and on %[2]s: signal, noise and their difference, CCQ, rates and "+
				"airMAX capacity of each end. Compare them: very different signals or chains point to "+
				"alignment, a damaged cable or interference at one end.\n"+
				"2. network_locate with devices left empty: the switch ports the LLDP neighbors %[1]s and "+
				"%[2]s hang on; if LLDP does not show them, network_locate with the MAC address of each "+
				"radio.\n"+
				"3. switch_errors with interval 30s on each of those switches: CRC errors growing on the "+
				"port of a radio point to its cable.\n"+
				"4. switch_poe on each of those switches: whether the port of each radio delivers power, "+
				"its class and watts, and the budget left.\n"+
				"End with the state of the link, which end or cable is at fault and what to check on site.",
				arguments["near"], arguments["far"])
		},
	}
}

func lanProblem() prompt {
	return prompt{
		name: "lan_problem", title: "LAN problem",
		description: "Find out, read only, why a LAN is cut or slow: loops and broadcast storms, ARP spoofing, " +
			"addresses or MAC addresses used twice, DHCP, DNS or DHCPv6 servers and IPv6 routers that are not " +
			"allowed, and hosts that answer for names they do not hold.",
		arguments: []*mcp.PromptArgument{
			argument("interface", "Interface of this host on that LAN (default every one).", false),
		},
		text: func(arguments map[string]string) string {
			asked := ""
			if name := strings.TrimSpace(arguments["interface"]); name != "" {
				asked = ", interface " + name
			}

			return "The LAN is cut or slow, or a host loses its gateway. Find out why, read only, changing " +
				"nothing:\n" +
				"1. network_monitor_events: what netbrida monitor saw lately, if it runs on this host: the " +
				"problems still open, when each started and the audits that fail. Go on with the steps below " +
				"to see the LAN now.\n" +
				"2. network_loop_audit with ports true: broadcast and multicast storms, ports that send back what they " +
				"receive, MAC addresses that move between ports, this host's MAC address on a port that is " +
				"not the way toward it, the spanning tree and its root, and switches or routers that LLDP " +
				"shows on access ports. A storm or a reflection names the port that " +
				"closes the loop.\n" +
				"3. network_arp_audit with stations true" + asked + ": an address of this host claimed by " +
				"another MAC address, addresses whose MAC address changed or flips in this host's ARP table or " +
				"in a switch's, watched hosts on another address or switch port, the events of the last " +
				"hour, the switch port of each MAC address, new devices and access ports flooded with MAC " +
				"addresses.\n" +
				"4. If step 3 found a claimed or changing address, network_arp_watch with duration 2m" + asked +
				", to see it happen: who sends the frames, gratuitous ARP and IPv6 neighbor advertisements, " +
				"redirects toward another router, this host's frames coming back, hosts that sweep the LAN by " +
				"ARP, even slowly, DHCP servers and IPv6 routers heard meanwhile and DHCP starvation. " +
				"It needs root or CAP_NET_RAW; if it fails for that, say so and go on.\n" +
				"5. network_rogue_audit" + asked + ": DHCP, DNS or DHCPv6 servers and IPv6 routers the " +
				"configuration does not allow, which give hosts a wrong address, gateway or name server, and " +
				"the gateways, name servers and prefixes the allowed ones announce, also those arp-watch heard. " +
				"It needs root or " +
				"CAP_NET_RAW too.\n" +
				"6. network_poison_audit" + asked + ": hosts that answer LLMNR, NBT-NS or mDNS queries, over " +
				"IPv4 or IPv6, for names they do not hold or for wpad, which sends the hosts that ask, their " +
				"logins and their web traffic, to them.\n" +
				"7. If UniFi devices are configured, network_unifi_audit for disconnections and firmware updates.\n" +
				"8. For each port the findings name, switch_diagnose_port with interval 30s; and " +
				"network_locate with each MAC address involved.\n" +
				"End with what is happening, the port or device at fault and what to do on site, such as " +
				"unplugging the cable that closes a loop, turning on STP or loop detection, or finding the " +
				"device that claims the address, serves DHCP, advertises itself as a router or answers for names: " +
				"netbrida changes none of that."
		},
	}
}

func addPrompts(server *mcp.Server) {
	for _, item := range prompts() {
		definition := new(mcp.Prompt)
		definition.Name, definition.Title, definition.Description = item.name, item.title, item.description
		definition.Arguments = item.arguments

		server.AddPrompt(definition, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
			for _, wanted := range item.arguments {
				if wanted.Required && strings.TrimSpace(req.Params.Arguments[wanted.Name]) == "" {
					return nil, fmt.Errorf("%w: %s needs %s", ErrArguments, item.name, wanted.Name)
				}
			}

			content := new(mcp.TextContent)
			content.Text = item.text(req.Params.Arguments)

			message := new(mcp.PromptMessage)
			message.Role, message.Content = "user", content

			result := new(mcp.GetPromptResult)
			result.Description, result.Messages = item.description, []*mcp.PromptMessage{message}

			return result, nil
		})
	}
}
