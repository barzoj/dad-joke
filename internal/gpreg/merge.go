package gpreg

import "strings"

// ident is a case-insensitive (key, value) identity for one pol instruction.
type ident struct {
	key   string
	value string
}

func idOf(e Entry) ident {
	return ident{key: strings.ToLower(e.Key), value: strings.ToLower(e.Value)}
}

// Capture is a foreign instruction we replaced, restored on rollback of ours.
type Capture struct {
	Entry   Entry
	Present bool
}

// Owned is one instruction we currently own, plus the capture taken when we
// replaced a pre-existing foreign entry at the same identity (if any).
type Owned struct {
	Entry    Entry
	Previous *Capture
}

// MergeResult is the merged instruction list and the new ownership set.
type MergeResult struct {
	Entries []Entry
	Owned   []Owned
	Changed bool
}

// Merge applies desired (ours) onto existing while preserving foreign
// instructions we do not own. Removing an owned identity restores the captured
// previous instruction when one was recorded. A second merge of the same
// desired list against the result is a no-op (Changed=false, byte-stable
// Entries when Encode is applied).
func Merge(existing []Entry, desired []Entry, previously []Owned) MergeResult {
	prevByID := make(map[ident]Owned, len(previously))
	for _, o := range previously {
		prevByID[idOf(o.Entry)] = o
	}
	desiredByID := make(map[ident]Entry, len(desired))
	desiredOrder := make([]ident, 0, len(desired))
	seenDesired := make(map[ident]struct{}, len(desired))
	for _, e := range desired {
		id := idOf(e)
		desiredByID[id] = e
		if _, ok := seenDesired[id]; ok {
			continue
		}
		seenDesired[id] = struct{}{}
		desiredOrder = append(desiredOrder, id)
	}

	existingByID := make(map[ident]Entry, len(existing))
	for _, e := range existing {
		existingByID[idOf(e)] = e
	}

	out := make([]Entry, 0, len(existing)+len(desired))
	placed := make(map[ident]struct{}, len(desired)+len(existing))
	newOwned := make([]Owned, 0, len(desired))
	ownedSeen := make(map[ident]struct{}, len(desired))

	for _, e := range existing {
		id := idOf(e)
		if want, ok := desiredByID[id]; ok {
			out = append(out, want)
			placed[id] = struct{}{}
			if _, dup := ownedSeen[id]; !dup {
				ownedSeen[id] = struct{}{}
				newOwned = append(newOwned, captureFor(id, want, existingByID, prevByID))
			}
			continue
		}
		if prev, wasOurs := prevByID[id]; wasOurs {
			if prev.Previous != nil && prev.Previous.Present {
				out = append(out, prev.Previous.Entry)
			}
			continue
		}
		out = append(out, e)
		placed[id] = struct{}{}
	}

	for _, id := range desiredOrder {
		if _, ok := placed[id]; ok {
			continue
		}
		want := desiredByID[id]
		out = append(out, want)
		placed[id] = struct{}{}
		if _, dup := ownedSeen[id]; !dup {
			ownedSeen[id] = struct{}{}
			newOwned = append(newOwned, captureFor(id, want, existingByID, prevByID))
		}
	}

	return MergeResult{
		Entries: out,
		Owned:   newOwned,
		Changed: !EqualSlice(existing, out),
	}
}

func captureFor(id ident, want Entry, existing map[ident]Entry, prev map[ident]Owned) Owned {
	o := Owned{Entry: want}
	if old, ok := prev[id]; ok && old.Previous != nil {
		// Keep the original foreign capture across re-applies.
		cp := *old.Previous
		o.Previous = &cp
		return o
	}
	ex, ok := existing[id]
	if !ok {
		return o
	}
	if Equal(ex, want) {
		return o
	}
	if old, wasOurs := prev[id]; wasOurs && Equal(old.Entry, ex) {
		return o
	}
	cp := Capture{Entry: ex, Present: true}
	o.Previous = &cp
	return o
}
