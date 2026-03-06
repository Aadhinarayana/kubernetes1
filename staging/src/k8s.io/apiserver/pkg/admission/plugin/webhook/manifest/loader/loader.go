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

// Package loader provides generic functionality to load webhook configurations
// from manifest files. It handles file reading, YAML/JSON decoding, and generic
// manifest validation. Type-specific defaulting and validation (e.g., scheme-based
// defaulting via internal types) are injected by callers through the AcceptObjectFunc
// callback.
package loader

import (
	"fmt"
	"sort"
	"strings"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission/plugin/manifest"
	"k8s.io/apiserver/pkg/admission/plugin/webhook"
)

const staticConfigSuffix = manifest.StaticConfigSuffix

// AcceptObjectFunc processes a decoded runtime.Object and returns zero or more
// typed results. The callback is responsible for type dispatch, defaulting,
// validation, and any other type-specific processing. seenNames tracks
// configuration names for duplicate detection across files.
type AcceptObjectFunc[T any] func(obj runtime.Object, gvk *schema.GroupVersionKind, filePath string, seenNames map[string]string) ([]T, error)

// LoadManifests loads webhook configurations from manifest files in dir using
// the provided decoder and acceptObject callback. It handles file I/O, YAML
// splitting, decoding, and deterministic sorting by name. The decoder should be
// created by the caller with whatever scheme is appropriate (e.g., with full
// internal type install for kube-apiserver, or a minimal v1-only scheme for
// other consumers).
func LoadManifests[T any](
	dir string,
	decoder runtime.Decoder,
	acceptObject AcceptObjectFunc[T],
	getName func(T) string,
) ([]T, string, error) {
	fileDocs, hash, err := manifest.LoadFiles(dir)
	if err != nil {
		return nil, "", err
	}

	configs := make([]T, 0)
	seenNames := map[string]string{}

	for _, fd := range fileDocs {
		obj, gvk, err := decoder.Decode(fd.Doc, nil, nil)
		if err != nil {
			return nil, "", fmt.Errorf("failed to decode document in file %q: %w", fd.FilePath, err)
		}

		items, err := acceptObject(obj, gvk, fd.FilePath, seenNames)
		if err != nil {
			return nil, "", err
		}
		configs = append(configs, items...)
	}

	sort.Slice(configs, func(i, j int) bool {
		return getName(configs[i]) < getName(configs[j])
	})

	return configs, hash, nil
}

// ValidateManifestName checks that the object name is non-empty, has the required
// .static.k8s.io suffix, and is unique within its type.
func ValidateManifestName(name, kind, filePath string, seenNames map[string]string) error {
	if len(name) == 0 {
		return fmt.Errorf("%s in file %q must have a name", kind, filePath)
	}
	if !strings.HasSuffix(name, staticConfigSuffix) {
		return fmt.Errorf("%s %q in file %q must have a name ending with %q", kind, name, filePath, staticConfigSuffix)
	}
	if prevFile, ok := seenNames[name]; ok {
		return fmt.Errorf("duplicate %s name %q found in file %q (previously seen in %q)", kind, name, filePath, prevFile)
	}
	seenNames[name] = filePath
	return nil
}

// ValidateWebhookClientConfig checks that a webhook uses URL-based client config
// (service references are not supported for static manifests).
func ValidateWebhookClientConfig(webhookName, configName, kind string, cc admissionregistrationv1.WebhookClientConfig, filePath string) error {
	if cc.Service != nil {
		return fmt.Errorf("webhook %q in %s %q (file %q): clientConfig.service is not supported for static manifests; use clientConfig.url instead", webhookName, kind, configName, filePath)
	}
	if cc.URL == nil || len(*cc.URL) == 0 {
		return fmt.Errorf("webhook %q in %s %q (file %q): clientConfig.url is required for static manifests", webhookName, kind, configName, filePath)
	}
	return nil
}

// ValidatingLoadResult holds the validating webhook configurations loaded from manifest files.
type ValidatingLoadResult struct {
	// Configurations is the list of loaded validating webhook configurations.
	Configurations []*admissionregistrationv1.ValidatingWebhookConfiguration
	// Hash is the hex-encoded FNV-64a hash of all loaded files, used for change detection.
	Hash string
}

// MutatingLoadResult holds the mutating webhook configurations loaded from manifest files.
type MutatingLoadResult struct {
	// Configurations is the list of loaded mutating webhook configurations.
	Configurations []*admissionregistrationv1.MutatingWebhookConfiguration
	// Hash is the hex-encoded FNV-64a hash of all loaded files, used for change detection.
	Hash string
}

// BuildValidatingAccessors builds webhook accessors from validating webhook configurations.
func BuildValidatingAccessors(configs []*admissionregistrationv1.ValidatingWebhookConfiguration) []webhook.WebhookAccessor {
	var accessors []webhook.WebhookAccessor
	for _, config := range configs {
		names := map[string]int{}
		for i := range config.Webhooks {
			w := &config.Webhooks[i]
			n := w.Name
			uid := fmt.Sprintf("manifest/%s/%s/%d", config.Name, n, names[n])
			names[n]++
			accessors = append(accessors, webhook.NewValidatingWebhookAccessor(uid, config.Name, w))
		}
	}
	return accessors
}

// BuildMutatingAccessors builds webhook accessors from mutating webhook configurations.
func BuildMutatingAccessors(configs []*admissionregistrationv1.MutatingWebhookConfiguration) []webhook.WebhookAccessor {
	var accessors []webhook.WebhookAccessor
	for _, config := range configs {
		names := map[string]int{}
		for i := range config.Webhooks {
			w := &config.Webhooks[i]
			n := w.Name
			uid := fmt.Sprintf("manifest/%s/%s/%d", config.Name, n, names[n])
			names[n]++
			accessors = append(accessors, webhook.NewMutatingWebhookAccessor(uid, config.Name, w))
		}
	}
	return accessors
}

// GetWebhookAccessors returns webhook accessors for all validating webhooks.
func (r *ValidatingLoadResult) GetWebhookAccessors() []webhook.WebhookAccessor {
	return BuildValidatingAccessors(r.Configurations)
}

// GetWebhookAccessors returns webhook accessors for all mutating webhooks.
func (r *MutatingLoadResult) GetWebhookAccessors() []webhook.WebhookAccessor {
	return BuildMutatingAccessors(r.Configurations)
}
