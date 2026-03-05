/*
Copyright The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package loader provides generic functionality to load policy and binding
// configurations from manifest files. It handles file reading, YAML/JSON
// decoding, and generic manifest validation. Type-specific defaulting and
// validation (e.g., scheme-based defaulting via internal types) are injected
// by callers through callback functions.
package loader

import (
	"fmt"
	"sort"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/admission/plugin/manifest"
)

// LoadPolicyManifests is a generic helper that loads policy and binding manifests
// from a directory. It handles file I/O, decoding, validation, and binding-reference
// checking for any policy/binding type pair. The decoder should be created by the
// caller with whatever scheme is appropriate (e.g., with full internal type install
// for kube-apiserver, or a minimal v1-only scheme for other consumers).
func LoadPolicyManifests[P any, B any](
	dir string,
	decoder runtime.Decoder,
	extractPolicy func(runtime.Object) ([]P, bool),
	extractBinding func(runtime.Object) ([]B, bool),
	processPolicy func(P, string, map[string]string) error,
	processBinding func(B, string, map[string]string) error,
	getPolicyName func(P) string,
	getBindingName func(B) string,
	getBindingPolicyName func(B) string,
	policyKind string,
	bindingKind string,
) ([]P, []B, string, error) {
	fileDocs, hash, err := manifest.LoadFiles(dir)
	if err != nil {
		return nil, nil, "", err
	}

	policies := make([]P, 0)
	bindings := make([]B, 0)
	seenPolicyNames := map[string]string{}
	seenBindingNames := map[string]string{}

	for _, fd := range fileDocs {
		obj, gvk, err := decoder.Decode(fd.Doc, nil, nil)
		if err != nil {
			return nil, nil, "", fmt.Errorf("failed to decode document in file %q: %w", fd.FilePath, err)
		}

		if items, ok := extractPolicy(obj); ok {
			for _, p := range items {
				if err := processPolicy(p, fd.FilePath, seenPolicyNames); err != nil {
					return nil, nil, "", err
				}
				policies = append(policies, p)
			}
		} else if items, ok := extractBinding(obj); ok {
			for _, b := range items {
				if err := processBinding(b, fd.FilePath, seenBindingNames); err != nil {
					return nil, nil, "", err
				}
				bindings = append(bindings, b)
			}
		} else if list, ok := obj.(*metav1.List); ok {
			for _, rawItem := range list.Items {
				itemObj, itemGVK, err := decoder.Decode(rawItem.Raw, nil, nil)
				if err != nil {
					return nil, nil, "", fmt.Errorf("failed to decode list item in file %q: %w", fd.FilePath, err)
				}
				if items, ok := extractPolicy(itemObj); ok {
					for _, p := range items {
						if err := processPolicy(p, fd.FilePath, seenPolicyNames); err != nil {
							return nil, nil, "", err
						}
						policies = append(policies, p)
					}
				} else if items, ok := extractBinding(itemObj); ok {
					for _, b := range items {
						if err := processBinding(b, fd.FilePath, seenBindingNames); err != nil {
							return nil, nil, "", err
						}
						bindings = append(bindings, b)
					}
				} else {
					return nil, nil, "", fmt.Errorf("file %q contains unsupported resource type %v in List; only %s and %s are supported", fd.FilePath, itemGVK, policyKind, bindingKind)
				}
			}
		} else {
			return nil, nil, "", fmt.Errorf("file %q contains unsupported resource type %v; only %s, %s, and their List variants are supported", fd.FilePath, gvk, policyKind, bindingKind)
		}
	}

	if err := ValidateBindingReferences(policies, bindings, getPolicyName, getBindingName, getBindingPolicyName, bindingKind); err != nil {
		return nil, nil, "", err
	}

	// Sort for deterministic ordering, matching the webhook loader behavior.
	sort.Slice(policies, func(i, j int) bool {
		return getPolicyName(policies[i]) < getPolicyName(policies[j])
	})
	sort.Slice(bindings, func(i, j int) bool {
		return getBindingName(bindings[i]) < getBindingName(bindings[j])
	})

	return policies, bindings, hash, nil
}

// ValidateBindingReferences ensures all bindings reference policies that exist in the manifest set.
func ValidateBindingReferences[P any, B any](policies []P, bindings []B, getPolicyName func(P) string, getBindingName func(B) string, getBindingPolicyName func(B) string, bindingKind string) error {
	policyNames := sets.New[string]()
	for _, policy := range policies {
		policyNames.Insert(getPolicyName(policy))
	}
	for _, binding := range bindings {
		if !policyNames.Has(getBindingPolicyName(binding)) {
			return fmt.Errorf("%s %q references policy %q which does not exist in the manifest directory", bindingKind, getBindingName(binding), getBindingPolicyName(binding))
		}
	}
	return nil
}
