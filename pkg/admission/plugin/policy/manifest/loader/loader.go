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

// Package loader provides functionality to load VAP/MAP configurations from
// manifest files with scheme-based defaulting and validation.
package loader

import (
	"fmt"
	"strings"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apiserver/pkg/admission/plugin/manifest"
	policyloader "k8s.io/apiserver/pkg/admission/plugin/policy/manifest/loader"
	webhookloader "k8s.io/apiserver/pkg/admission/plugin/webhook/manifest/loader"
	admissionregistration "k8s.io/kubernetes/pkg/apis/admissionregistration"
	admissionregistrationinstall "k8s.io/kubernetes/pkg/apis/admissionregistration/install"
	"k8s.io/kubernetes/pkg/apis/admissionregistration/validation"
)

const staticConfigSuffix = manifest.StaticConfigSuffix

var (
	scheme = runtime.NewScheme()
	codecs = serializer.NewCodecFactory(scheme, serializer.EnableStrict)
)

func init() {
	admissionregistrationinstall.Install(scheme)
	scheme.AddUnversionedTypes(metav1.SchemeGroupVersion, &metav1.List{}, &metav1.Status{})
}

// LoadedPolicyManifests holds the VAP configurations loaded from manifest files.
type LoadedPolicyManifests struct {
	// Policies is the list of loaded ValidatingAdmissionPolicy resources.
	Policies []*admissionregistrationv1.ValidatingAdmissionPolicy
	// Bindings is the list of loaded ValidatingAdmissionPolicyBinding resources.
	Bindings []*admissionregistrationv1.ValidatingAdmissionPolicyBinding
	// Hash is the hex-encoded FNV-64a hash of all loaded files, used for change detection.
	Hash string
}

// LoadManifestsFromDirectory reads all YAML and JSON files from the specified directory
// and parses them as ValidatingAdmissionPolicy or ValidatingAdmissionPolicyBinding resources.
// Files are processed in alphabetical order for deterministic behavior.
func LoadManifestsFromDirectory(dir string) (*LoadedPolicyManifests, error) {
	policies, bindings, hash, err := policyloader.LoadPolicyManifests(
		dir,
		codecs.UniversalDeserializer(),
		extractVAP,
		extractVAPB,
		processVAP,
		processVAPB,
		func(p *admissionregistrationv1.ValidatingAdmissionPolicy) string { return p.Name },
		func(b *admissionregistrationv1.ValidatingAdmissionPolicyBinding) string { return b.Name },
		func(b *admissionregistrationv1.ValidatingAdmissionPolicyBinding) string {
			return b.Spec.PolicyName
		},
		"ValidatingAdmissionPolicy",
		"ValidatingAdmissionPolicyBinding",
	)
	if err != nil {
		return nil, err
	}
	return &LoadedPolicyManifests{
		Policies: policies,
		Bindings: bindings,
		Hash:     hash,
	}, nil
}

// extractVAP extracts ValidatingAdmissionPolicy items from a decoded object.
func extractVAP(obj runtime.Object) ([]*admissionregistrationv1.ValidatingAdmissionPolicy, bool) {
	switch config := obj.(type) {
	case *admissionregistrationv1.ValidatingAdmissionPolicy:
		return []*admissionregistrationv1.ValidatingAdmissionPolicy{config}, true
	case *admissionregistrationv1.ValidatingAdmissionPolicyList:
		items := make([]*admissionregistrationv1.ValidatingAdmissionPolicy, len(config.Items))
		for i := range config.Items {
			items[i] = &config.Items[i]
		}
		return items, true
	default:
		return nil, false
	}
}

// extractVAPB extracts ValidatingAdmissionPolicyBinding items from a decoded object.
func extractVAPB(obj runtime.Object) ([]*admissionregistrationv1.ValidatingAdmissionPolicyBinding, bool) {
	switch config := obj.(type) {
	case *admissionregistrationv1.ValidatingAdmissionPolicyBinding:
		return []*admissionregistrationv1.ValidatingAdmissionPolicyBinding{config}, true
	case *admissionregistrationv1.ValidatingAdmissionPolicyBindingList:
		items := make([]*admissionregistrationv1.ValidatingAdmissionPolicyBinding, len(config.Items))
		for i := range config.Items {
			items[i] = &config.Items[i]
		}
		return items, true
	default:
		return nil, false
	}
}

// processVAP applies defaulting, validation, and manifest-specific checks.
func processVAP(policy *admissionregistrationv1.ValidatingAdmissionPolicy, filePath string, seenNames map[string]string) error {
	if err := defaultAndValidateVAP(policy, filePath); err != nil {
		return err
	}
	return validateManifestPolicy(policy, filePath, seenNames)
}

// processVAPB applies defaulting, validation, and manifest-specific checks.
func processVAPB(binding *admissionregistrationv1.ValidatingAdmissionPolicyBinding, filePath string, seenNames map[string]string) error {
	if err := defaultAndValidateVAPB(binding, filePath); err != nil {
		return err
	}
	return validateManifestBinding(binding, filePath, seenNames)
}

// defaultAndValidateVAP applies scheme defaults and standard validation.
func defaultAndValidateVAP(policy *admissionregistrationv1.ValidatingAdmissionPolicy, filePath string) error {
	scheme.Default(policy)

	internalObj := &admissionregistration.ValidatingAdmissionPolicy{}
	if err := scheme.Convert(policy, internalObj, nil); err != nil {
		return fmt.Errorf("ValidatingAdmissionPolicy %q in %q: conversion error: %w", policy.Name, filePath, err)
	}
	if errs := validation.ValidateValidatingAdmissionPolicy(internalObj); len(errs) > 0 {
		return fmt.Errorf("ValidatingAdmissionPolicy %q in %q: %w", policy.Name, filePath, errs.ToAggregate())
	}
	resultObj := &admissionregistrationv1.ValidatingAdmissionPolicy{}
	if err := scheme.Convert(internalObj, resultObj, nil); err != nil {
		return fmt.Errorf("ValidatingAdmissionPolicy %q in %q: back-conversion error: %w", policy.Name, filePath, err)
	}
	*policy = *resultObj
	return nil
}

// defaultAndValidateVAPB applies scheme defaults and standard validation.
func defaultAndValidateVAPB(binding *admissionregistrationv1.ValidatingAdmissionPolicyBinding, filePath string) error {
	scheme.Default(binding)

	internalObj := &admissionregistration.ValidatingAdmissionPolicyBinding{}
	if err := scheme.Convert(binding, internalObj, nil); err != nil {
		return fmt.Errorf("ValidatingAdmissionPolicyBinding %q in %q: conversion error: %w", binding.Name, filePath, err)
	}
	if errs := validation.ValidateValidatingAdmissionPolicyBinding(internalObj); len(errs) > 0 {
		return fmt.Errorf("ValidatingAdmissionPolicyBinding %q in %q: %w", binding.Name, filePath, errs.ToAggregate())
	}
	resultObj := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}
	if err := scheme.Convert(internalObj, resultObj, nil); err != nil {
		return fmt.Errorf("ValidatingAdmissionPolicyBinding %q in %q: back-conversion error: %w", binding.Name, filePath, err)
	}
	*binding = *resultObj
	return nil
}

// validateManifestPolicy validates manifest-specific constraints for a ValidatingAdmissionPolicy.
func validateManifestPolicy(policy *admissionregistrationv1.ValidatingAdmissionPolicy, filePath string, seenNames map[string]string) error {
	if err := webhookloader.ValidateManifestName(policy.Name, "ValidatingAdmissionPolicy", filePath, seenNames); err != nil {
		return err
	}
	if policy.Spec.ParamKind != nil {
		return fmt.Errorf("ValidatingAdmissionPolicy %q in file %q: spec.paramKind is not supported for static manifests", policy.Name, filePath)
	}
	return nil
}

// validateManifestBinding validates manifest-specific constraints for a ValidatingAdmissionPolicyBinding.
func validateManifestBinding(binding *admissionregistrationv1.ValidatingAdmissionPolicyBinding, filePath string, seenNames map[string]string) error {
	if err := webhookloader.ValidateManifestName(binding.Name, "ValidatingAdmissionPolicyBinding", filePath, seenNames); err != nil {
		return err
	}
	if len(binding.Spec.PolicyName) == 0 {
		return fmt.Errorf("ValidatingAdmissionPolicyBinding %q in file %q must reference a policy (spec.policyName)", binding.Name, filePath)
	}
	if !strings.HasSuffix(binding.Spec.PolicyName, staticConfigSuffix) {
		return fmt.Errorf("ValidatingAdmissionPolicyBinding %q in file %q: spec.policyName %q must end with %q", binding.Name, filePath, binding.Spec.PolicyName, staticConfigSuffix)
	}
	if binding.Spec.ParamRef != nil {
		return fmt.Errorf("ValidatingAdmissionPolicyBinding %q in file %q: spec.paramRef is not supported for static manifests", binding.Name, filePath)
	}
	return nil
}
