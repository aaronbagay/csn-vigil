// Package todo marks functions that are declared but not written yet.
//
// A stub's body is a single line:
//
//	panic(todo.NotImplemented("store.Open"))
//
// Tests that hit one are reported as skipped (see tests/testutil). Replace the
// panic with a real body and the matching tests start running on their own.
// Delete this package once nothing imports it.
package todo

// NotImplemented is the panic value of a stub. It holds the function's name.
type NotImplemented string

func (n NotImplemented) Error() string { return string(n) + " is not implemented yet" }
