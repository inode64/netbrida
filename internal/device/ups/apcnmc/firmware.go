package apcnmc

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/sleep"
	"github.com/inode64/netbrida/internal/transport/ftpclient"
)

const (
	rebootPause = 20 * time.Second
	ftpRetry    = 10 * time.Second
	ftpProbe    = 10 * time.Second
	backLimit   = 10 * time.Minute
)

// imageName is the name of a Schneider image: apc_hwNN_MODULE_XYZ.bin carries version vX.Y.Z of MODULE for the
// cards of generation NN.
var imageName = regexp.MustCompile(`^apc_(hw\d+)_(.+)_(\d)(\d)(\d)\.bin$`)

func firmwareSpec() *action.Spec {
	return &action.Spec{
		Run:      firmware,
		Kind:     config.KindUPS,
		Name:     "firmware",
		Families: families(),
		Change:   nil,
		Level:    config.LevelAdmin,
		Summary: "Upgrade an NMC2 card by FTP in the order Schneider asks for (FAQ FA293874): bootmon, then " +
			"AOS, then the application. Each upload reboots the card: it waits until FTP answers again and " +
			"checks on the console that the module has the new version before going on. Modules already at " +
			"their version are skipped. The UPS output is not interrupted.",
		Params: []action.Param{
			{
				Name: paramDir, Type: action.String, Required: true,
				Description: "Directory on this host with the three Schneider images: apc_hwNN_bootmon_XYZ.bin, " +
					"apc_hwNN_aos_XYZ.bin and the application, such as apc_hwNN_sumx_XYZ.bin, of one card only.",
			},
			viaConsole(),
		},
	}
}

// step is one image to install and the version the console shows once installed.
type step struct {
	file, field, version string
}

// steps finds the bootmon, AOS and application images in dir, the latest of each. Images of two generations of
// cards or of two applications are refused: nothing tells which the card takes, and the order of their names does
// not.
func steps(dir string) ([]step, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "apc_hw*_[0-9][0-9][0-9].bin"))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", action.ErrArguments, err)
	}

	slices.Sort(paths)

	latest := map[string]step{}
	generations, applications := map[string]bool{}, map[string]bool{}

	for _, path := range paths {
		match := imageName.FindStringSubmatch(filepath.Base(path))
		if match == nil {
			continue
		}

		image := step{
			file: path, field: moduleField(match[2]),
			version: match[2] + ":v" + match[3] + "." + match[4] + "." + match[5],
		}
		latest[image.field] = image
		generations[match[1]] = true

		if image.field == fieldApp {
			applications[match[2]] = true
		}
	}

	if len(generations) > 1 || len(applications) > 1 {
		return nil, fmt.Errorf("%w: %s has images for more than one card (%s; %s)", action.ErrArguments, dir,
			strings.Join(slices.Sorted(maps.Keys(generations)), ", "),
			strings.Join(slices.Sorted(maps.Keys(applications)), ", "))
	}

	return ordered(latest, dir)
}

// The modules of a card, as its console names them.
const (
	fieldBootmon = "Bootmon"
	fieldAOS     = "AOS"
	fieldApp     = "App"
)

func moduleField(module string) string {
	switch module {
	case "bootmon":
		return fieldBootmon
	case "aos":
		return fieldAOS
	default:
		return fieldApp
	}
}

// ordered puts the images in the order to install them; each one must be there with something in it.
func ordered(images map[string]step, dir string) ([]step, error) {
	list := make([]step, 0, len(images))

	for _, field := range []string{fieldBootmon, fieldAOS, fieldApp} {
		image, found := images[field]
		if !found {
			return nil, fmt.Errorf("%w: no %s image in %s", action.ErrArguments, field, dir)
		}

		info, err := os.Stat(image.file)
		if err != nil || info.Size() == 0 {
			return nil, fmt.Errorf("%w: %s is empty or unreadable", action.ErrArguments, image.file)
		}

		list = append(list, image)
	}

	return list, nil
}

func firmware(ctx context.Context, req *action.Request) error {
	images, err := steps(req.Args.String(paramDir))
	if err != nil {
		return err
	}

	nmc, err := consoleCard(req)
	if err != nil {
		return err
	}

	before, err := nmc.versions(ctx)
	if err != nil {
		return err
	}

	req.Printf("%s: before: %s", req.Name, describe(before))

	for _, image := range images {
		if before[image.field] == image.version {
			req.Printf("%s: %s is already %s", req.Name, image.field, image.version)

			continue
		}

		err = install(ctx, req, image)
		if err != nil {
			return err
		}

		before, err = nmc.versions(ctx)
		if err != nil {
			return err
		}

		req.Printf("%s: %s -> %s", req.Name, image.field, before[image.field])

		if before[image.field] != image.version {
			return fmt.Errorf("%w: %s is %q, not %s; stopping", errUnexpected, image.field, before[image.field],
				image.version)
		}
	}

	req.Printf("%s: after: %s", req.Name, describe(before))

	return nil
}

func describe(found map[string]string) string {
	return fmt.Sprintf("Bootmon %s, AOS %s, App %s", found[fieldBootmon], found[fieldAOS], found[fieldApp])
}

// install uploads one image and waits for the card to come back from the reboot that installs it.
func install(ctx context.Context, req *action.Request, image step) error {
	name := filepath.Base(image.file)
	req.Printf("%s: uploading %s (%s)", req.Name, name, time.Now().Format(time.TimeOnly))

	uploadCtx, cancel := context.WithTimeout(ctx, uploadTimeout)
	err := putFile(uploadCtx, req, viaFTP, image.file, name)

	cancel()

	if err != nil {
		return err
	}

	return waitFTP(ctx, req)
}

// waitFTP waits until the card accepts an FTP login again: it is the last service to come back.
func waitFTP(ctx context.Context, req *action.Request) error {
	password, err := req.Password()
	if err != nil {
		return err
	}

	start := time.Now()

	err = sleep.For(ctx, rebootPause)

	for err == nil {
		if probeFTP(ctx, req, password) {
			req.Printf("%s: answers after %s", req.Name, time.Since(start).Round(time.Second))

			return nil
		}

		if time.Since(start) > backLimit {
			return fmt.Errorf("%w: %s is not back after %s", errUnexpected, req.Name, backLimit)
		}

		err = sleep.For(ctx, ftpRetry)
	}

	return err
}

func probeFTP(ctx context.Context, req *action.Request, password string) bool {
	ctx, cancel := context.WithTimeout(ctx, ftpProbe)
	defer cancel()

	client, err := ftpclient.Dial(ctx, req.Host(), req.User(), password)
	if err != nil {
		return false
	}

	_ = client.Close() //nolint:errcheck // The login was the probe.

	return true
}
