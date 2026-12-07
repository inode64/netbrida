// Package packetsock opens the Linux packet sockets of the ARP capture and of the DHCP and IPv6 probes.
package packetsock

import "time"

// ReadTimeout bounds each read, so that a reader notices the end of its wait.
const ReadTimeout = 250 * time.Millisecond
