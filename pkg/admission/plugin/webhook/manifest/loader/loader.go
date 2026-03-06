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

// Package loader provides kube-apiserver-specific webhook manifest loading with
// scheme-based defaulting and validation. The generic load loop lives in the
// staging loader package; this package injects the kube-apiserver scheme, internal
// type conversion, and API validation.
package loader

import (
	"fmt"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	stagingloader "k8s.io/apiserver/pkg/admission/plugin/webhook/manifest/loader"
	admissionregistration "k8s.io/kubernetes/pkg/apis/admissionregistration"
	admissionregistrationinstall "k8s.io/kubernetes/pkg/apis/admissionregistration/install"
	"k8s.io/kubernetes/pkg/apis/admissionregistration/validation"
)

// Re-export staging types so existing callers keep working.
type ValidatingLoadResult = stagingloader.ValidatingLoadResult
type MutatingLoadResult = stagingloader.MutatingLoadResult

var (
	scheme = runtime.NewScheme()
	codecs = serializer.NewCodecFactory(scheme, serializer.EnableStrict)
)

func init() {
	admissionregistrationinstall.Install(scheme)
	scheme.AddUnversionedTypes(metav1.SchemeGroupVersion, &metav1.List{}, &metav1.Status{})
}

// LoadValidatingManifests reads all YAML and JSON files from the specified directory
// and parses them as ValidatingWebhookConfiguration resources.
// Files containing MutatingWebhookConfiguration cause an error.
// Files are processed in alphabetical order for deterministic behavior.
func LoadValidatingManifests(dir string) (*ValidatingLoadResult, error) {
	configs, hash, err := stagingloader.LoadManifests(dir, codecs.UniversalDeserializer(), func(obj runtime.Object, gvk *schema.GroupVersionKind, filePath string, seenNames map[string]string) ([]*admissionregistrationv1.ValidatingWebhookConfiguration, error) {
		return acceptObject(obj, gvk, filePath, seenNames, extractValidating, processValidatingWebhook, "ValidatingWebhookConfiguration")
	}, func(c *admissionregistrationv1.ValidatingWebhookConfiguration) string { return c.Name })
	if err != nil {
		return nil, err
	}
	return &ValidatingLoadResult{Configurations: configs, Hash: hash}, nil
}

// LoadMutatingManifests reads all YAML and JSON files from the specified directory
// and parses them as MutatingWebhookConfiguration resources.
// Files containing ValidatingWebhookConfiguration cause an error.
// Files are processed in alphabetical order for deterministic behavior.
func LoadMutatingManifests(dir string) (*MutatingLoadResult, error) {
	configs, hash, err := stagingloader.LoadManifests(dir, codecs.UniversalDeserializer(), func(obj runtime.Object, gvk *schema.GroupVersionKind, filePath string, seenNames map[string]string) ([]*admissionregistrationv1.MutatingWebhookConfiguration, error) {
		return acceptObject(obj, gvk, filePath, seenNames, extractMutating, processMutatingWebhook, "MutatingWebhookConfiguration")
	}, func(c *admissionregistrationv1.MutatingWebhookConfiguration) string { return c.Name })
	if err != nil {
		return nil, err
	}
	return &MutatingLoadResult{Configurations: configs, Hash: hash}, nil
}

// acceptObject is a generic helper that handles type dispatch for decoded objects.
// extract attempts to get typed items from a single object or typed List.
// process validates each individual item.
// The metav1.List case and default error case are handled generically.
func acceptObject[T runtime.Object](
	obj runtime.Object,
	gvk *schema.GroupVersionKind,
	filePath string,
	seenNames map[string]string,
	extract func(runtime.Object) ([]T, bool),
	process func(T, string, map[string]string) error,
	typeName string,
) ([]T, error) {
	// Try single item or typed list via extract
	if items, ok := extract(obj); ok {
		for _, item := range items {
			if err := process(item, filePath, seenNames); err != nil {
				return nil, err
			}
		}
		return items, nil
	}

	// Handle generic v1.List
	if list, ok := obj.(*metav1.List); ok {
		var items []T
		for _, rawItem := range list.Items {
			itemObj, itemGVK, err := codecs.UniversalDeserializer().Decode(rawItem.Raw, nil, nil)
			if err != nil {
				return nil, fmt.Errorf("failed to decode list item in file %q: %w", filePath, err)
			}
			extracted, ok := extract(itemObj)
			if !ok {
				return nil, fmt.Errorf("file %q contains unsupported resource type %v in List; only %s is supported in this directory", filePath, itemGVK, typeName)
			}
			for _, item := range extracted {
				if err := process(item, filePath, seenNames); err != nil {
					return nil, fmt.Errorf("in List: %w", err)
				}
			}
			items = append(items, extracted...)
		}
		return items, nil
	}

	return nil, fmt.Errorf("file %q contains unsupported resource type %v; only %s and its List variants are supported", filePath, gvk, typeName)
}

func extractValidating(obj runtime.Object) ([]*admissionregistrationv1.ValidatingWebhookConfiguration, bool) {
	if c, ok := obj.(*admissionregistrationv1.ValidatingWebhookConfiguration); ok {
		return []*admissionregistrationv1.ValidatingWebhookConfiguration{c}, true
	}
	if l, ok := obj.(*admissionregistrationv1.ValidatingWebhookConfigurationList); ok {
		items := make([]*admissionregistrationv1.ValidatingWebhookConfiguration, len(l.Items))
		for i := range l.Items {
			items[i] = &l.Items[i]
		}
		return items, true
	}
	return nil, false
}

func extractMutating(obj runtime.Object) ([]*admissionregistrationv1.MutatingWebhookConfiguration, bool) {
	if c, ok := obj.(*admissionregistrationv1.MutatingWebhookConfiguration); ok {
		return []*admissionregistrationv1.MutatingWebhookConfiguration{c}, true
	}
	if l, ok := obj.(*admissionregistrationv1.MutatingWebhookConfigurationList); ok {
		items := make([]*admissionregistrationv1.MutatingWebhookConfiguration, len(l.Items))
		for i := range l.Items {
			items[i] = &l.Items[i]
		}
		return items, true
	}
	return nil, false
}

// processValidatingWebhook applies defaulting, standard validation, and manifest-specific
// validation to a ValidatingWebhookConfiguration.
func processValidatingWebhook(config *admissionregistrationv1.ValidatingWebhookConfiguration, filePath string, seenNames map[string]string) error {
	if err := defaultAndValidateVWC(config, filePath); err != nil {
		return err
	}
	return validateManifestVWC(config, filePath, seenNames)
}

// processMutatingWebhook applies defaulting, standard validation, and manifest-specific
// validation to a MutatingWebhookConfiguration.
func processMutatingWebhook(config *admissionregistrationv1.MutatingWebhookConfiguration, filePath string, seenNames map[string]string) error {
	if err := defaultAndValidateMWC(config, filePath); err != nil {
		return err
	}
	return validateManifestMWC(config, filePath, seenNames)
}

// defaultAndValidateVWC applies scheme defaults and runs standard validation
// on a ValidatingWebhookConfiguration.
func defaultAndValidateVWC(config *admissionregistrationv1.ValidatingWebhookConfiguration, filePath string) error {
	scheme.Default(config)

	internalObj := &admissionregistration.ValidatingWebhookConfiguration{}
	if err := scheme.Convert(config, internalObj, nil); err != nil {
		return fmt.Errorf("ValidatingWebhookConfiguration %q in %q: conversion error: %w", config.Name, filePath, err)
	}
	if errs := validation.ValidateValidatingWebhookConfiguration(internalObj); len(errs) > 0 {
		return fmt.Errorf("ValidatingWebhookConfiguration %q in %q: %w", config.Name, filePath, errs.ToAggregate())
	}
	// Convert back to get the fully defaulted and validated v1 object
	resultConfig := &admissionregistrationv1.ValidatingWebhookConfiguration{}
	if err := scheme.Convert(internalObj, resultConfig, nil); err != nil {
		return fmt.Errorf("ValidatingWebhookConfiguration %q in %q: back-conversion error: %w", config.Name, filePath, err)
	}
	*config = *resultConfig
	return nil
}

// defaultAndValidateMWC applies scheme defaults and runs standard validation
// on a MutatingWebhookConfiguration.
func defaultAndValidateMWC(config *admissionregistrationv1.MutatingWebhookConfiguration, filePath string) error {
	scheme.Default(config)

	internalObj := &admissionregistration.MutatingWebhookConfiguration{}
	if err := scheme.Convert(config, internalObj, nil); err != nil {
		return fmt.Errorf("MutatingWebhookConfiguration %q in %q: conversion error: %w", config.Name, filePath, err)
	}
	if errs := validation.ValidateMutatingWebhookConfiguration(internalObj); len(errs) > 0 {
		return fmt.Errorf("MutatingWebhookConfiguration %q in %q: %w", config.Name, filePath, errs.ToAggregate())
	}
	resultConfig := &admissionregistrationv1.MutatingWebhookConfiguration{}
	if err := scheme.Convert(internalObj, resultConfig, nil); err != nil {
		return fmt.Errorf("MutatingWebhookConfiguration %q in %q: back-conversion error: %w", config.Name, filePath, err)
	}
	*config = *resultConfig
	return nil
}

// validateManifestVWC runs manifest-specific validation on a ValidatingWebhookConfiguration.
// These are additional constraints beyond standard API validation.
func validateManifestVWC(config *admissionregistrationv1.ValidatingWebhookConfiguration, filePath string, seenNames map[string]string) error {
	if err := stagingloader.ValidateManifestName(config.Name, "ValidatingWebhookConfiguration", filePath, seenNames); err != nil {
		return err
	}
	for _, wh := range config.Webhooks {
		if err := stagingloader.ValidateWebhookClientConfig(wh.Name, config.Name, "ValidatingWebhookConfiguration", wh.ClientConfig, filePath); err != nil {
			return err
		}
	}
	return nil
}

// validateManifestMWC runs manifest-specific validation on a MutatingWebhookConfiguration.
func validateManifestMWC(config *admissionregistrationv1.MutatingWebhookConfiguration, filePath string, seenNames map[string]string) error {
	if err := stagingloader.ValidateManifestName(config.Name, "MutatingWebhookConfiguration", filePath, seenNames); err != nil {
		return err
	}
	for _, wh := range config.Webhooks {
		if err := stagingloader.ValidateWebhookClientConfig(wh.Name, config.Name, "MutatingWebhookConfiguration", wh.ClientConfig, filePath); err != nil {
			return err
		}
	}
	return nil
}
