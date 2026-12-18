// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"encoding/json"
	"reflect"
)

var marshalerType = reflect.TypeFor[json.Marshaler]()

// emptyLists returns a copy of v in which every nil slice is replaced by an
// empty one, so the API sends [] rather than null: the interface iterates
// over lists, and an empty workspace (first start) used to break every view
// (lab correction C4). Unexported fields, byte slices and types with their
// own JSON encoding are left as they are.
func emptyLists(v any) any {
	if v == nil {
		return nil
	}
	rv := reflect.ValueOf(v)
	cp := reflect.New(rv.Type()).Elem()
	cp.Set(rv)
	fillLists(cp, 0)
	return cp.Interface()
}

func fillLists(v reflect.Value, depth int) {
	if depth > 32 || !v.IsValid() {
		return
	}
	t := v.Type()
	if t.Implements(marshalerType) || reflect.PointerTo(t).Implements(marshalerType) {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			e := reflect.New(t.Elem())
			e.Elem().Set(v.Elem())
			fillLists(e.Elem(), depth+1)
			v.Set(e)
		}
	case reflect.Interface:
		if !v.IsNil() {
			e := reflect.New(v.Elem().Type()).Elem()
			e.Set(v.Elem())
			fillLists(e, depth+1)
			v.Set(e)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if t.Field(i).IsExported() {
				fillLists(v.Field(i), depth+1)
			}
		}
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return
		}
		if v.IsNil() {
			v.Set(reflect.MakeSlice(t, 0, 0))
			return
		}
		c := reflect.MakeSlice(t, v.Len(), v.Len())
		reflect.Copy(c, v)
		for i := range c.Len() {
			fillLists(c.Index(i), depth+1)
		}
		v.Set(c)
	case reflect.Array:
		for i := range v.Len() {
			fillLists(v.Index(i), depth+1)
		}
	case reflect.Map:
		if v.IsNil() {
			return
		}
		m := reflect.MakeMapWithSize(t, v.Len())
		it := v.MapRange()
		for it.Next() {
			e := reflect.New(t.Elem()).Elem()
			e.Set(it.Value())
			fillLists(e, depth+1)
			m.SetMapIndex(it.Key(), e)
		}
		v.Set(m)
	}
}
