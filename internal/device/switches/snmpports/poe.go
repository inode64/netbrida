package snmpports

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// POWER-ETHERNET-MIB (RFC 3621): ports indexed by group and port, the power supply by group, in watts.
const (
	pethAdmin       = ".1.3.6.1.2.1.105.1.1.1.3"
	pethDetection   = ".1.3.6.1.2.1.105.1.1.1.6"
	pethClass       = ".1.3.6.1.2.1.105.1.1.1.10"
	pethPower       = ".1.3.6.1.2.1.105.1.3.1.1.2"
	pethOperStatus  = ".1.3.6.1.2.1.105.1.3.1.1.3"
	pethConsumption = ".1.3.6.1.2.1.105.1.3.1.1.4"
)

// TPLINK-POWER-OVER-ETHERNET-MIB: ports indexed by port number, power in tenths of a watt.
const (
	tplinkGlobal      = ".1.3.6.1.4.1.11863.6.56.1.1.1"
	tplinkPortStatus  = ".1.3.6.1.4.1.11863.6.56.1.1.2.1.1.2"
	tplinkPortPower   = ".1.3.6.1.4.1.11863.6.56.1.1.2.1.1.7"
	tplinkPortClass   = ".1.3.6.1.4.1.11863.6.56.1.1.2.1.1.10"
	tplinkPowerStatus = ".1.3.6.1.4.1.11863.6.56.1.1.2.1.1.11"
	// Instances of tplinkGlobal: tpSystemPowerLimit, tpSystemPowerConsumption and tpSystemPowerRemain.
	tplinkLimit       = "1.0"
	tplinkConsumption = "3.0"
	tplinkRemain      = "4.0"
)

// dlinkPortPower is dPoeIfPower of DLINKSW-POE-MIB, in milliwatts, indexed as POWER-ETHERNET-MIB.
const dlinkPortPower = ".1.3.6.1.4.1.171.14.24.1.3.2.2.1.4"

// The PoE port table of D-Link DGS-1210 F switches (firmware 6.x), indexed by unit and port as
// POWER-ETHERNET-MIB, all as text: the watts with a decimal, the class ("Class 3", "N/A") and the state
// ("POWER ON", "POWER OFF"). Their POWER-ETHERNET-MIB reports ports that deliver power as searching and
// the others as disabled, so this table wins. No MIB of it is published: the columns were read off the
// switches, whose watts per port add up to the consumption their POWER-ETHERNET-MIB gives.
const (
	dlinkFPortWatts  = ".1.3.6.1.4.1.171.11.153.1000.22.1.1.9"
	dlinkFPortClass  = ".1.3.6.1.4.1.171.11.153.1000.22.1.1.12"
	dlinkFPortStatus = ".1.3.6.1.4.1.171.11.153.1000.22.1.1.99"
)

const (
	tenths          = 10
	milli           = 1000
	enabledValue    = "enabled"
	disabledValue   = "disabled"
	deliveringValue = "delivering"
	offValue        = "off"
)

// supply is the PoE of one port.
type supply struct {
	admin, status, class, watts string
	group, port                 int
}

func (f *functions) poe(ctx context.Context, req *action.Request) error {
	client, err := f.open(req)
	if err != nil {
		return err
	}

	supplies, err := readSupplies(ctx, client)
	if err != nil {
		return err
	}

	budget, err := readBudget(ctx, client)
	if err != nil {
		return err
	}

	for _, line := range budget {
		req.Printf("%s", line)
	}

	if len(supplies) == 0 {
		req.Printf("%s: no PoE port reported by SNMP (POWER-ETHERNET-MIB, TP-Link or D-Link PoE MIB)", req.Name)

		return nil
	}

	// Names only help: a switch whose IF-MIB fails still shows its PoE.
	list, portsErr := ports(ctx, client)
	if portsErr != nil {
		req.Printf("%s: no port names: %v", req.Name, portsErr)
	}

	rows := make([][]string, 0, len(supplies))

	for _, item := range supplies {
		name := named(list, item.group, item.port)
		if name == "" {
			name = missing
		}

		rows = append(rows, []string{
			strconv.Itoa(item.group) + "/" + strconv.Itoa(item.port), name, item.admin, item.status, item.class,
			item.watts,
		})
	}

	return uniform.PrintTable(
		req,
		append([][]string{{"PSE/PORT", "NAME", "POE", headStatus, "CLASS", "WATTS"}}, rows...),
	)
}

func readSupplies(ctx context.Context, client snmpclient.Agent) ([]supply, error) {
	standard, err := walk(ctx, client, pethAdmin, pethDetection, pethClass, dlinkPortPower)
	if err != nil {
		return nil, err
	}

	vendor, err := walk(ctx, client, tplinkPortStatus, tplinkPortPower, tplinkPortClass, tplinkPowerStatus)
	if err != nil {
		return nil, err
	}

	dlinkF, err := walk(ctx, client, dlinkFPortStatus, dlinkFPortWatts, dlinkFPortClass)
	if err != nil {
		return nil, err
	}

	supplies := standardSupplies(standard)
	tplinkSupplies(supplies, vendor)
	dlinkFSupplies(supplies, dlinkF)
	ordered := slices.Collect(maps.Values(supplies))
	slices.SortFunc(ordered, func(left, right supply) int {
		return cmp.Or(cmp.Compare(left.group, right.group), cmp.Compare(left.port, right.port))
	})

	return ordered, nil
}

func readBudget(ctx context.Context, client snmpclient.Agent) ([]string, error) {
	budget, err := walk(ctx, client, pethPower, pethOperStatus, pethConsumption, tplinkGlobal)
	if err != nil {
		return nil, err
	}

	return budgetLines(budget), nil
}

// standardSupplies reads POWER-ETHERNET-MIB, with the watts of the D-Link table under the same index.
func standardSupplies(columns []table) map[[2]int]supply {
	supplies := map[[2]int]supply{}

	for index, admin := range columns[0] {
		group, port, ok := groupPort(index)
		if !ok {
			continue
		}

		item := supply{
			admin:  pick(admin.Value, map[string]string{"1": enabledValue, "2": disabledValue}),
			status: pick(columns[1][index].Value, detectionNames()),
			class:  pick(columns[2][index].Value, map[string]string{"1": "0", "2": "1", "3": "2", "4": "3", "5": "4"}),
			watts:  missing, group: group, port: port,
		}

		if power, found := columns[3][index]; found {
			item.watts = scaled(power.Value, milli)
		}

		supplies[[2]int{group, port}] = item
	}

	return supplies
}

func detectionNames() map[string]string {
	return map[string]string{
		"1": disabledValue, "2": "searching", "3": deliveringValue, "4": "fault", "5": "test", "6": "other fault",
	}
}

// tplinkSupplies adds the TP-Link table, which has the watts and a finer status, to group 1.
func tplinkSupplies(supplies map[[2]int]supply, columns []table) {
	statuses := map[string]string{
		"0": offValue, "1": "turning on", "2": deliveringValue, "3": "overload", "4": "short circuit",
		"5": "nonstandard PD", "6": "voltage high", "7": "voltage low", "8": "hardware fault",
		"9": "overtemperature",
	}

	for index, enabled := range columns[0] {
		port, err := strconv.Atoi(index)
		if err != nil {
			continue
		}

		item, found := supplies[[2]int{1, port}]
		if !found {
			item = supply{admin: missing, status: missing, class: missing, watts: missing, group: 1, port: port}
		}

		item.admin = pick(enabled.Value, map[string]string{"0": disabledValue, "1": enabledValue})

		if power, ok := columns[1][index]; ok {
			item.watts = scaled(power.Value, tenths)
		}

		if class, ok := columns[2][index]; ok {
			// 7 is class-not-defined.
			item.class = pick(class.Value, map[string]string{
				"0": "0", "1": "1", "2": "2", "3": "3", "4": "4", "7": missing,
			})
		}

		if status, ok := columns[3][index]; ok {
			item.status = pick(status.Value, statuses)
		}

		supplies[[2]int{1, port}] = item
	}
}

// dlinkFSupplies adds the PoE table of D-Link DGS-1210 F switches, under the index of POWER-ETHERNET-MIB.
func dlinkFSupplies(supplies map[[2]int]supply, columns []table) {
	for index, status := range columns[0] {
		group, port, ok := groupPort(index)
		if !ok {
			continue
		}

		item, found := supplies[[2]int{group, port}]
		if !found {
			item = supply{admin: missing, status: missing, class: missing, watts: missing, group: group, port: port}
		}

		state := strings.ToLower(strings.TrimSpace(status.Display()))
		item.status = pick(state, map[string]string{"power on": deliveringValue, "power off": offValue})

		if watts, ok := columns[1][index]; ok {
			item.watts = scaled(strings.TrimSpace(watts.Display()), 1)
		}

		if class, ok := columns[2][index]; ok {
			number, isClass := strings.CutPrefix(strings.TrimSpace(class.Display()), "Class ")
			item.class = missing

			if isClass {
				item.class = number
			}
		}

		supplies[[2]int{group, port}] = item
	}
}

// budgetLines describes the power supplies: POWER-ETHERNET-MIB in watts and the TP-Link totals in tenths.
func budgetLines(columns []table) []string {
	var lines []string

	for _, group := range slices.Sorted(maps.Keys(columns[0])) {
		// D-Link DGS-1210 F switches give 0, which is no state of the MIB.
		state := pick(columns[1][group].Value, map[string]string{"1": "on", "2": offValue, "3": "faulty"})
		if state == columns[1][group].Value {
			state = "state " + state + " unknown"
		}

		lines = append(lines, fmt.Sprintf("PSE %s: %s, %s W used of %s W", group, state,
			valueOr(columns[2][group].Value), valueOr(columns[0][group].Value)))
	}

	global := columns[3]
	if limit, found := global[tplinkLimit]; found {
		lines = append(lines, fmt.Sprintf("PoE budget: %s W used of %s W, %s W left",
			scaled(global[tplinkConsumption].Value, tenths), scaled(limit.Value, tenths),
			scaled(global[tplinkRemain].Value, tenths)))
	}

	return lines
}

func groupPort(index string) (int, int, bool) {
	groupText, portText, found := strings.Cut(index, ".")
	group, groupErr := strconv.Atoi(groupText)
	port, portErr := strconv.Atoi(portText)

	return group, port, found && groupErr == nil && portErr == nil
}

// pick names a value, showing it as it came when it has no name and missing when absent.
func pick(value string, names map[string]string) string {
	if value == "" {
		return missing
	}

	if name, found := names[value]; found {
		return name
	}

	return value
}

func valueOr(value string) string {
	if value == "" {
		return missing
	}

	return value
}

// scaled divides an integer by divisor, as watts from tenths or milliwatts.
func scaled(value string, divisor int) string {
	number, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return valueOr(value)
	}

	return strconv.FormatFloat(number/float64(divisor), 'f', 1, 64)
}
