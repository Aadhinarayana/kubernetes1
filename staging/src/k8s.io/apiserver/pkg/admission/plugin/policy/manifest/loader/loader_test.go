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

package loader

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	webhookloader "k8s.io/apiserver/pkg/admission/plugin/webhook/manifest/loader"
)

var (
	testScheme = runtime.NewScheme()
	testCodecs serializer.CodecFactory
)

func init() {
	utilruntime.Must(admissionregistrationv1.AddToScheme(testScheme))
	testScheme.AddUnversionedTypes(metav1.SchemeGroupVersion, &metav1.List{}, &metav1.Status{})
	testCodecs = serializer.NewCodecFactory(testScheme, serializer.EnableStrict)
}

type testPolicy struct {
	Name string
}
type testBinding struct {
	Name       string
	PolicyName string
}

func extractTestPolicy(obj runtime.Object) ([]testPolicy, bool) {
	switch p := obj.(type) {
	case *admissionregistrationv1.ValidatingAdmissionPolicy:
		return []testPolicy{{Name: p.Name}}, true
	case *admissionregistrationv1.ValidatingAdmissionPolicyList:
		var items []testPolicy
		for i := range p.Items {
			items = append(items, testPolicy{Name: p.Items[i].Name})
		}
		return items, true
	default:
		return nil, false
	}
}

func extractTestBinding(obj runtime.Object) ([]testBinding, bool) {
	switch b := obj.(type) {
	case *admissionregistrationv1.ValidatingAdmissionPolicyBinding:
		return []testBinding{{Name: b.Name, PolicyName: b.Spec.PolicyName}}, true
	case *admissionregistrationv1.ValidatingAdmissionPolicyBindingList:
		var items []testBinding
		for i := range b.Items {
			items = append(items, testBinding{Name: b.Items[i].Name, PolicyName: b.Items[i].Spec.PolicyName})
		}
		return items, true
	default:
		return nil, false
	}
}

func processTestPolicy(p testPolicy, filePath string, seenNames map[string]string) error {
	return webhookloader.ValidateManifestName(p.Name, "ValidatingAdmissionPolicy", filePath, seenNames)
}

func processTestBinding(b testBinding, filePath string, seenNames map[string]string) error {
	return webhookloader.ValidateManifestName(b.Name, "ValidatingAdmissionPolicyBinding", filePath, seenNames)
}

func TestLoadPolicyManifests(t *testing.T) {
	tests := []struct {
		name           string
		files          map[string]string
		wantPolicies   int
		wantBindings   int
		wantErr        bool
		wantErrContain string
	}{
		{
			name: "load policy and binding",
			files: map[string]string{
				"policy.yaml": `
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: test-policy.static.k8s.io
spec:
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE"]
      resources: ["pods"]
  validations:
  - expression: "true"
`,
				"binding.yaml": `
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: test-binding.static.k8s.io
spec:
  policyName: test-policy.static.k8s.io
  validationActions:
  - Deny
`,
			},
			wantPolicies: 1,
			wantBindings: 1,
		},
		{
			name:         "empty directory",
			files:        map[string]string{},
			wantPolicies: 0,
			wantBindings: 0,
		},
		{
			name: "binding references non-existent policy",
			files: map[string]string{
				"binding.yaml": `
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: orphan.static.k8s.io
spec:
  policyName: does-not-exist.static.k8s.io
  validationActions:
  - Deny
`,
			},
			wantErr:        true,
			wantErrContain: "does not exist",
		},
		{
			name: "duplicate policy names",
			files: map[string]string{
				"01-policy.yaml": `
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: dup.static.k8s.io
spec:
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE"]
      resources: ["pods"]
  validations:
  - expression: "true"
`,
				"02-policy.yaml": `
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: dup.static.k8s.io
spec:
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE"]
      resources: ["pods"]
  validations:
  - expression: "true"
`,
			},
			wantErr:        true,
			wantErrContain: "duplicate",
		},
		{
			name: "unsupported resource type",
			files: map[string]string{
				"wrong.yaml": `
apiVersion: v1
kind: ConfigMap
metadata:
  name: not-a-policy
`,
			},
			wantErr:        true,
			wantErrContain: "failed to decode document",
		},
		{
			name: "v1.List with policy and binding",
			files: map[string]string{
				"list.yaml": `
apiVersion: v1
kind: List
items:
- apiVersion: admissionregistration.k8s.io/v1
  kind: ValidatingAdmissionPolicy
  metadata:
    name: v1list-policy.static.k8s.io
  spec:
    matchConstraints:
      resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["pods"]
    validations:
    - expression: "true"
- apiVersion: admissionregistration.k8s.io/v1
  kind: ValidatingAdmissionPolicyBinding
  metadata:
    name: v1list-binding.static.k8s.io
  spec:
    policyName: v1list-policy.static.k8s.io
    validationActions:
    - Deny
`,
			},
			wantPolicies: 1,
			wantBindings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range tt.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
					t.Fatalf("failed to write file %s: %v", name, err)
				}
			}

			policies, bindings, _, err := LoadPolicyManifests(
				dir,
				testCodecs.UniversalDeserializer(),
				extractTestPolicy,
				extractTestBinding,
				processTestPolicy,
				processTestBinding,
				func(p testPolicy) string { return p.Name },
				func(b testBinding) string { return b.Name },
				func(b testBinding) string { return b.PolicyName },
				"ValidatingAdmissionPolicy",
				"ValidatingAdmissionPolicyBinding",
			)

			if tt.wantErr {
				if err == nil {
					t.Error("expected error but got none")
				} else if tt.wantErrContain != "" && !strings.Contains(err.Error(), tt.wantErrContain) {
					t.Errorf("expected error containing %q, got %q", tt.wantErrContain, err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(policies) != tt.wantPolicies {
				t.Errorf("expected %d policies, got %d", tt.wantPolicies, len(policies))
			}
			if len(bindings) != tt.wantBindings {
				t.Errorf("expected %d bindings, got %d", tt.wantBindings, len(bindings))
			}
		})
	}
}

func TestValidateBindingReferences(t *testing.T) {
	policies := []testPolicy{{Name: "policy-a"}, {Name: "policy-b"}}
	goodBindings := []testBinding{{Name: "b1", PolicyName: "policy-a"}, {Name: "b2", PolicyName: "policy-b"}}
	badBindings := []testBinding{{Name: "b1", PolicyName: "policy-missing"}}

	getName := func(p testPolicy) string { return p.Name }
	getBindName := func(b testBinding) string { return b.Name }
	getBindPolicy := func(b testBinding) string { return b.PolicyName }

	if err := ValidateBindingReferences(policies, goodBindings, getName, getBindName, getBindPolicy, "TestBinding"); err != nil {
		t.Errorf("unexpected error for valid bindings: %v", err)
	}

	if err := ValidateBindingReferences(policies, badBindings, getName, getBindName, getBindPolicy, "TestBinding"); err == nil {
		t.Error("expected error for binding referencing non-existent policy")
	}
}
