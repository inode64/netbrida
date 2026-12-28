package ups

// Outputs names the values of upsBasicOutputStatus of PowerNet-MIB.
func Outputs() map[string]string {
	return map[string]string{
		"1": "unknown", "2": "on line", "3": "on battery", "4": "on smart boost", "5": "timed sleeping",
		"6": "software bypass", "7": "off", "8": "rebooting", "9": "switched bypass",
		"10": "hardware failure bypass", "11": "sleeping until power returns", "12": "on smart trim",
		"13": "eco mode", "14": "hot standby", "15": "on battery test", "16": "emergency static bypass",
		"17": "static bypass standby", "18": "power saving mode", "19": "spot mode", "20": "eConversion",
		"21": "charger spot mode", "22": "inverter spot mode", "23": "active load",
		"24": "battery discharge spot mode", "25": "inverter standby", "26": "charger only",
		"27": "distributed energy reserve", "28": "self test",
	}
}

// Mains lists the upsBasicOutputStatus values, other than on line, of a UPS that feeds its load from the mains,
// correcting the voltage or saving energy: worth a note, not an alarm.
func Mains() []string { return []string{"4", "12", "13", "14", "18", "20", "23"} }
