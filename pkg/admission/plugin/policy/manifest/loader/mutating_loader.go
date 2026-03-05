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

// Package loader provides functionality to load policy configurations from manifest files.
// This file handles MutatingAdmissionPolicy and MutatingAdmissionPolicyBinding resources.
// It uses the package-level scheme and codecs variables defined in loader.go for
// decoding, defaulting, and validation.
package loader

import (
	"fmt"
	"strings"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/runtime"
	policyloader "k8s.io/apiserver/pkg/admission/plugin/policy/manifest/loader"
	webhookloader "k8s.io/apiserver/pkg/admission/plugin/webhook/manifest/loader"
	admissionregistration "k8s.io/kubernetes/pkg/apis/admissionregistration"
	"k8s.io/kubernetes/pkg/apis/admissionregistration/validation"
)

// LoadedMutatingPolicyManifests holds the MAP configurations loaded from manifest files.
type LoadedMutatingPolicyManifests struct {
	// Policies is the list of loaded MutatingAdmissionPolicy resources.
	Policies []*admissionregistrationv1.MutatingAdmissionPolicy
	// Bindings is the list of loaded MutatingAdmissionPolicyBinding resources.
	Bindings []*admissionregistrationv1.MutatingAdmissionPolicyBinding
	// Hash is the hex-encoded FNV-64a hash of all loaded files, used for change detection.
	Hash string
}

// LoadMutatingManifestsFromDirectory reads all YAML and JSON files from the specified directory
// and parses them as MutatingAdmissionPolicy or MutatingAdmissionPolicyBinding resources.
// Files are processed in alphabetical order for deterministic behavior.
func LoadMutatingManifestsFromDirectory(dir string) (*LoadedMutatingPolicyManifests, error) {
	policies, bindings, hash, err := policyloader.LoadPolicyManifests(
		dir,
		codecs.UniversalDeserializer(),
		extractMAP,
		extractMAPB,
		processMAP,
		processMAPB,
		func(p *admissionregistrationv1.MutatingAdmissionPolicy) string { return p.Name },
		func(b *admissionregistrationv1.MutatingAdmissionPolicyBinding) string { return b.Name },
		func(b *admissionregistrationv1.MutatingAdmissionPolicyBinding) string {
			return b.Spec.PolicyName
		},
		"MutatingAdmissionPolicy",
		"MutatingAdmissionPolicyBinding",
	)
	if err != nil {
		return nil, err
	}
	return &LoadedMutatingPolicyManifests{
		Policies: policies,
		Bindings: bindings,
		Hash:     hash,
	}, nil
}

// extractMAP extracts MutatingAdmissionPolicy items from a decoded object.
func extractMAP(obj runtime.Object) ([]*admissionregistrationv1.MutatingAdmissionPolicy, bool) {
	switch config := obj.(type) {
	case *admissionregistrationv1.MutatingAdmissionPolicy:
		return []*admissionregistrationv1.MutatingAdmissionPolicy{config}, true
	case *admissionregistrationv1.MutatingAdmissionPolicyList:
		items := make([]*admissionregistrationv1.MutatingAdmissionPolicy, len(config.Items))
		for i := range config.Items {
			items[i] = &config.Items[i]
		}
		return items, true
	default:
		return nil, false
	}
}

// extractMAPB extracts MutatingAdmissionPolicyBinding items from a decoded object.
func extractMAPB(obj runtime.Object) ([]*admissionregistrationv1.MutatingAdmissionPolicyBinding, bool) {
	switch config := obj.(type) {
	case *admissionregistrationv1.MutatingAdmissionPolicyBinding:
		return []*admissionregistrationv1.MutatingAdmissionPolicyBinding{config}, true
	case *admissionregistrationv1.MutatingAdmissionPolicyBindingList:
		items := make([]*admissionregistrationv1.MutatingAdmissionPolicyBinding, len(config.Items))
		for i := range config.Items {
			items[i] = &config.Items[i]
		}
		return items, true
	default:
		return nil, false
	}
}

// processMAP applies defaulting, validation, and manifest-specific checks.
func processMAP(policy *admissionregistrationv1.MutatingAdmissionPolicy, filePath string, seenNames map[string]string) error {
	if err := defaultAndValidateMAP(policy, filePath); err != nil {
		return err
	}
	return validateManifestMutatingPolicy(policy, filePath, seenNames)
}

// processMAPB applies defaulting, validation, and manifest-specific checks.
func processMAPB(binding *admissionregistrationv1.MutatingAdmissionPolicyBinding, filePath string, seenNames map[string]string) error {
	if err := defaultAndValidateMAPB(binding, filePath); err != nil {
		return err
	}
	return validateManifestMutatingBinding(binding, filePath, seenNames)
}

// defaultAndValidateMAP applies scheme defaults and standard validation.
func defaultAndValidateMAP(policy *admissionregistrationv1.MutatingAdmissionPolicy, filePath string) error {
	scheme.Default(policy)

	internalObj := &admissionregistration.MutatingAdmissionPolicy{}
	if err := scheme.Convert(policy, internalObj, nil); err != nil {
		return fmt.Errorf("MutatingAdmissionPolicy %q in %q: conversion error: %w", policy.Name, filePath, err)
	}
	if errs := validation.ValidateMutatingAdmissionPolicy(internalObj); len(errs) > 0 {
		return fmt.Errorf("MutatingAdmissionPolicy %q in %q: %w", policy.Name, filePath, errs.ToAggregate())
	}
	resultObj := &admissionregistrationv1.MutatingAdmissionPolicy{}
	if err := scheme.Convert(internalObj, resultObj, nil); err != nil {
		return fmt.Errorf("MutatingAdmissionPolicy %q in %q: back-conversion error: %w", policy.Name, filePath, err)
	}
	*policy = *resultObj
	return nil
}

// defaultAndValidateMAPB applies scheme defaults and standard validation.
func defaultAndValidateMAPB(binding *admissionregistrationv1.MutatingAdmissionPolicyBinding, filePath string) error {
	scheme.Default(binding)

	internalObj := &admissionregistration.MutatingAdmissionPolicyBinding{}
	if err := scheme.Convert(binding, internalObj, nil); err != nil {
		return fmt.Errorf("MutatingAdmissionPolicyBinding %q in %q: conversion error: %w", binding.Name, filePath, err)
	}
	if errs := validation.ValidateMutatingAdmissionPolicyBinding(internalObj); len(errs) > 0 {
		return fmt.Errorf("MutatingAdmissionPolicyBinding %q in %q: %w", binding.Name, filePath, errs.ToAggregate())
	}
	resultObj := &admissionregistrationv1.MutatingAdmissionPolicyBinding{}
	if err := scheme.Convert(internalObj, resultObj, nil); err != nil {
		return fmt.Errorf("MutatingAdmissionPolicyBinding %q in %q: back-conversion error: %w", binding.Name, filePath, err)
	}
	*binding = *resultObj
	return nil
}

// validateManifestMutatingPolicy validates manifest-specific constraints.
func validateManifestMutatingPolicy(policy *admissionregistrationv1.MutatingAdmissionPolicy, filePath string, seenNames map[string]string) error {
	if err := webhookloader.ValidateManifestName(policy.Name, "MutatingAdmissionPolicy", filePath, seenNames); err != nil {
		return err
	}
	if policy.Spec.ParamKind != nil {
		return fmt.Errorf("MutatingAdmissionPolicy %q in file %q: spec.paramKind is not supported for static manifests", policy.Name, filePath)
	}
	return nil
}

// validateManifestMutatingBinding validates manifest-specific constraints.
func validateManifestMutatingBinding(binding *admissionregistrationv1.MutatingAdmissionPolicyBinding, filePath string, seenNames map[string]string) error {
	if err := webhookloader.ValidateManifestName(binding.Name, "MutatingAdmissionPolicyBinding", filePath, seenNames); err != nil {
		return err
	}
	if len(binding.Spec.PolicyName) == 0 {
		return fmt.Errorf("MutatingAdmissionPolicyBinding %q in file %q must reference a policy (spec.policyName)", binding.Name, filePath)
	}
	if !strings.HasSuffix(binding.Spec.PolicyName, staticConfigSuffix) {
		return fmt.Errorf("MutatingAdmissionPolicyBinding %q in file %q: spec.policyName %q must end with %q", binding.Name, filePath, binding.Spec.PolicyName, staticConfigSuffix)
	}
	if binding.Spec.ParamRef != nil {
		return fmt.Errorf("MutatingAdmissionPolicyBinding %q in file %q: spec.paramRef is not supported for static manifests", binding.Name, filePath)
	}
	return nil
}
