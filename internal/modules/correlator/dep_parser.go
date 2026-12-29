// Package correlator matches what was found (technologies and dependencies)
// against what is known to be vulnerable (advisories).
package correlator

import (
	"errors"

	"csn-vigil/internal/bus"
	"csn-vigil/internal/todo"
)

// ErrUnsupportedManifest is returned for a file name that no parser handles.
var ErrUnsupportedManifest = errors.New("correlator: unsupported manifest")

// The parsers work in memory and never open the uploaded name. In all of them,
// project is the label for the result, such as "billing-api (go.mod)", and
// versions have no leading "v", because OSV expects them that way.

// ParseManifest picks a parser by file name and labels the result
// "<project> (<file>)".
//
// Spec: FR-INTEL-03.
//
// TODO: use only the last path element, for both "/" and "\".
func ParseManifest(filename, project string, data []byte) ([]bus.DependencyDiscovered, error) {
	panic(todo.NotImplemented("correlator.ParseManifest"))
}

// ParseGoMod reads the require directives of a go.mod. Direct is false for lines
// marked "// indirect".
//
// TODO: golang.org/x/mod/modfile does the parsing. Decide what "replace" means
// here: the replacement is what gets built, and a local path has no version.
func ParseGoMod(project string, data []byte) ([]bus.DependencyDiscovered, error) {
	panic(todo.NotImplemented("correlator.ParseGoMod"))
}

// ParsePackageJSON reads dependencies and devDependencies of a package.json. All
// of them are direct. The result is sorted by package name.
//
// TODO:
//   - A range is not a version. Use the lowest version that "^1.2.3", "~1.2.3",
//     ">=1.2.3", and "1.2.3" allow. The installed version may be newer, so this
//     can report too much. package-lock.json would be exact.
//   - Skip what has no version: "*", "latest", "file:", "workspace:", git, URLs.
func ParsePackageJSON(project string, data []byte) ([]bus.DependencyDiscovered, error) {
	panic(todo.NotImplemented("correlator.ParsePackageJSON"))
}

// ParseRequirements reads the "name==version" lines of a requirements.txt. Other
// lines have no single version and are skipped.
//
// TODO:
//   - Drop comments, extras ("requests[socks]"), environment markers after ";",
//     and options such as "-r" and "--hash".
//   - Normalize names as PEP 503 does: lowercase, and runs of "-", "_", and "."
//     become one "-".
func ParseRequirements(project string, data []byte) ([]bus.DependencyDiscovered, error) {
	panic(todo.NotImplemented("correlator.ParseRequirements"))
}
