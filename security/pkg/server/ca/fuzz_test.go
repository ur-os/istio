// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ca

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	pb "istio.io/api/security/v1alpha1"
	"istio.io/istio/pkg/kube"
	"istio.io/istio/pkg/security"
	mockca "istio.io/istio/security/pkg/pki/ca/mock"
	caerror "istio.io/istio/security/pkg/pki/error"
	"istio.io/istio/security/pkg/pki/util"
	"istio.io/istio/security/pkg/monitoring"
	"istio.io/istio/pkg/test"
)

// Minimal mockAuthenticator for fuzz_test.go
type mockAuthenticator struct {
	authSource             security.AuthSource
	identities             []string
	errMsg                 string
	k8sInfoPodName         string
	k8sInfoPodNamespace    string
	k8sInfoPodUID          string
	k8sInfoPodServiceAccount string
	callerNodeName         string
}

func (authn *mockAuthenticator) AuthenticatorType() string {
	return "mockAuthenticatorFuzz"
}

func (authn *mockAuthenticator) Authenticate(ctx security.AuthContext) (*security.Caller, error) {
	if len(authn.errMsg) > 0 {
		return nil, fmt.Errorf("%v", authn.errMsg)
	}
	return &security.Caller{
		AuthSource: authn.authSource,
		Identities: authn.identities,
		KubernetesInfo: security.KubernetesInfo{
			PodName:           authn.k8sInfoPodName,
			PodNamespace:      authn.k8sInfoPodNamespace,
			PodUID:            authn.k8sInfoPodUID,
			PodServiceAccount: authn.k8sInfoPodServiceAccount,
			NodeName:          authn.callerNodeName,
		},
	}, nil
}

// Minimal newMonitoringMetrics stub for fuzz_test.go
func newMonitoringMetrics() *monitoring.Metrics {
	return &monitoring.Metrics{}
}

func getExpectedGRPCCodeForCAError(caErrorCondition string) codes.Code {
	switch caErrorCondition {
	case "CANotReady":
		return codes.Internal
	case "CSRError":
		return codes.InvalidArgument
	case "TTLError":
		return codes.InvalidArgument
	case "CertGenError":
		return codes.Internal
	case "NoError":
		return codes.OK
	default:
		return codes.Unknown
	}
}

func FuzzCreateCertificate(f *testing.F) {
	// Default "caller" values for non-impersonation specific seeds
	const defaultCallerPodName = "caller-pod"
	const defaultCallerPodUID = "caller-uid"
	const defaultCallerNs = "caller-ns"
	const defaultCallerSA = "caller-sa"
	const defaultCallerNode = "caller-node"

	// Seed 1: Basic Success Seed
	f.Add("seed_basic_success_csr", []byte("cert"), []byte("cert_chain"), []byte("root_cert"),
		"", "NoError", false,
		"",
		defaultCallerPodName, defaultCallerNs, defaultCallerPodUID, defaultCallerSA, defaultCallerNode,
		"", false, "", "", false,
		"", false, "")

	// Seed 2: Authenticator Error Seed
	f.Add("seed_auth_error_csr", []byte("cert"), []byte("cert_chain"), []byte("root_cert"),
		"auth error", "NoError", false,
		"",
		defaultCallerPodName, defaultCallerNs, defaultCallerPodUID, defaultCallerSA, defaultCallerNode,
		"", false, "", "", false,
		"", false, "")

	// Seed 3: CA Error Seed (e.g., CSRError)
	f.Add("seed_ca_error_csr", []byte("cert"), []byte("cert_chain"), []byte("root_cert"),
		"", "CSRError", false,
		"",
		defaultCallerPodName, defaultCallerNs, defaultCallerPodUID, defaultCallerSA, defaultCallerNode,
		"", false, "", "", false,
		"", false, "")

	// Seed 4: No Authenticators Seed
	f.Add("seed_no_authn_csr", []byte("cert"), []byte("cert_chain"), []byte("root_cert"),
		"", "NoError", true,
		"",
		defaultCallerPodName, defaultCallerNs, defaultCallerPodUID, defaultCallerSA, defaultCallerNode,
		"", false, "", "", false,
		"", false, "")

	// Seed 5: Custom Signer Success Seed
	f.Add("seed_custom_signer_success_csr", []byte("cert_s"), []byte("chain_s"), []byte("root_s"),
		"", "NoError", false,
		"",
		defaultCallerPodName, defaultCallerNs, defaultCallerPodUID, defaultCallerSA, defaultCallerNode,
		"", false, "", "", false,
		"my-custom-signer", false, "leaf-s1|intermediate-s1|root-s1")

	// Seed 6: Custom Signer Error Seed
	f.Add("seed_custom_signer_error_csr", []byte("cert_s_err"), []byte("chain_s_err"), []byte("root_s_err"),
		"", "NoError", false,
		"",
		defaultCallerPodName, defaultCallerNs, defaultCallerPodUID, defaultCallerSA, defaultCallerNode,
		"", false, "", "", false,
		"my-custom-signer", true, "")

	// Seed 7: Successful Impersonation Seed
	f.Add("seed_impersonation_success_csr", []byte("cert_imp"), []byte("chain_imp"), []byte("root_imp"),
		"", "NoError", false,
		"spiffe://trust-domain/ns/target-ns/sa/target-sa",
		defaultCallerPodName, defaultCallerNs, defaultCallerPodUID, defaultCallerSA, "node1",
		"caller-ns/caller-sa", true, "target-ns", "target-sa", true,
		"", false, "")

	// Seed 8: Impersonation Failure - Caller Not Trusted
	f.Add("seed_impersonation_caller_not_trusted_csr", []byte("cert_imp_fail"), []byte("chain_imp_fail"), []byte("root_imp_fail"),
		"", "NoError", false,
		"spiffe://trust-domain/ns/target-ns/sa/target-sa",
		defaultCallerPodName, defaultCallerNs, defaultCallerPodUID, defaultCallerSA, "node1",
		"caller-ns/untrusted-sa", true, "target-ns", "target-sa", true,
		"", false, "")

	// Seed 9: Impersonation Failure - Target Pod Not Found
	f.Add("seed_impersonation_target_not_found_csr", []byte("cert_imp_fail"), []byte("chain_imp_fail"), []byte("root_imp_fail"),
		"", "NoError", false,
		"spiffe://trust-domain/ns/target-ns/sa/target-sa",
		defaultCallerPodName, defaultCallerNs, defaultCallerPodUID, defaultCallerSA, "node1",
		"caller-ns/caller-sa", false, "target-ns", "target-sa", true,
		"", false, "")

	// Seed 10: Impersonation Failure - Target Pod Not on Same Node
	f.Add("seed_impersonation_target_other_node_csr", []byte("cert_imp_fail"), []byte("chain_imp_fail"), []byte("root_imp_fail"),
		"", "NoError", false,
		"spiffe://trust-domain/ns/target-ns/sa/target-sa",
		defaultCallerPodName, defaultCallerNs, defaultCallerPodUID, defaultCallerSA, "node1",
		"caller-ns/caller-sa", true, "target-ns", "target-sa", false,
		"", false, "")

	// Seed 11: Impersonation Failure - Target Pod SA Mismatch
	f.Add("seed_impersonation_target_sa_mismatch_csr", []byte("cert_imp_fail"), []byte("chain_imp_fail"), []byte("root_imp_fail"),
		"", "NoError", false,
		"spiffe://trust-domain/ns/target-ns/sa/target-sa",
		defaultCallerPodName, defaultCallerNs, defaultCallerPodUID, defaultCallerSA, "node1",
		"caller-ns/caller-sa", true, "target-ns", "DIFFERENT-target-sa", true,
		"", false, "")

	f.Fuzz(func(t *testing.T,
		csrData string, signedCertData []byte, certChainData []byte, rootCertData []byte,
		authenticatorErrorMsg string, caErrorCondition string, noAuthenticators bool,
		impersonatedIdentityString string,
		callerK8sPodName string,
		callerK8sPodNamespace string,
		callerK8sPodUID string,
		callerK8sPodServiceAccount string,
		callerNodeName string,
		trustedCallerSA string,
		targetPodExists bool,
		targetPodNamespaceIfPresent string,
		targetPodSANameIfPresent string,
		targetPodOnCallersNodeIfPresent bool,
		certSignerString string,
		caSignWithCertChainError bool,
		caRespCertChainString string,
	) {
		// 1. Authenticator Setup
		var authenticators []security.Authenticator
		if !noAuthenticators {
			mockAuth := &mockAuthenticator{
				identities:             []string{"test-identity"},
				errMsg:                 authenticatorErrorMsg,
				k8sInfoPodName:         callerK8sPodName,
				k8sInfoPodNamespace:    callerK8sPodNamespace,
				k8sInfoPodUID:          callerK8sPodUID,
				k8sInfoPodServiceAccount: callerK8sPodServiceAccount,
				callerNodeName:         callerNodeName,
			}
			if authenticatorErrorMsg != "" {
				mockAuth.identities = nil
			}
			authenticators = []security.Authenticator{mockAuth}
		}

		// 2. Mock CA Setup
		var caSignErrForFuzzLogic error // Renamed to avoid conflict with actual CA's SignErr field if any
		switch caErrorCondition {
		case "CANotReady":
			caSignErrForFuzzLogic = caerror.NewError(caerror.CANotReady, fmt.Errorf("fake ca not ready error"))
		case "CSRError":
			caSignErrForFuzzLogic = caerror.NewError(caerror.CSRError, fmt.Errorf("fake csr error"))
		case "TTLError":
			caSignErrForFuzzLogic = caerror.NewError(caerror.TTLError, fmt.Errorf("fake ttl error"))
		case "CertGenError":
			caSignErrForFuzzLogic = caerror.NewError(caerror.CertGenError, fmt.Errorf("fake cert gen error"))
		case "NoError":
			caSignErrForFuzzLogic = nil
		default:
			caSignErrForFuzzLogic = nil
		}

		mockCA := &mockca.FakeCA{
			SignedCert:    signedCertData,
			KeyCertBundle: util.NewKeyCertBundleFromPem(nil, nil, certChainData, rootCertData),
			SignErr:       caSignErrForFuzzLogic,
		}
		if caSignWithCertChainError {
			mockCA.SignWithCertChainErr = fmt.Errorf("fake SignWithCertChain error")
			mockCA.RespCertChain = nil
		} else {
			mockCA.SignWithCertChainErr = nil
			if caRespCertChainString != "" {
				mockCA.RespCertChain = strings.Split(caRespCertChainString, "|")
			} else {
				mockCA.RespCertChain = []string{}
			}
		}

		// 3. Server Struct Base Setup
		server := &Server{
			ca:             mockCA,
			Authenticators: authenticators,
			monitoring:     newMonitoringMetrics(),
		}

		// 4. Real NodeAuthorizer Setup
		fakeKubeClient := kube.NewFakeClient()
		if targetPodExists {
			targetPodNodeActualName := "other-node-fuzz"
			if targetPodOnCallersNodeIfPresent {
				targetPodNodeActualName = callerNodeName
			}
			pod := &v1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "target-pod-for-" + targetPodSANameIfPresent,
					Namespace: targetPodNamespaceIfPresent,
					UID:       types.UID("uid-for-" + targetPodNamespaceIfPresent + "-" + targetPodSANameIfPresent),
				},
				Spec: v1.PodSpec{
					ServiceAccountName: targetPodSANameIfPresent,
					NodeName:           targetPodNodeActualName,
				},
			}
			fakeKubeClient.KubeObjects = append(fakeKubeClient.KubeObjects, pod.(runtime.Object))
		}

		stop := test.NewStop(t)
		fakeKubeClient.RunAndWait(stop)

		trustedAccounts := make(map[types.NamespacedName]struct{})
		if trustedCallerSA != "" {
			parts := strings.Split(trustedCallerSA, "/")
			if len(parts) == 2 {
				trustedAccounts[types.NamespacedName{Namespace: parts[0], Name: parts[1]}] = struct{}{}
			} else {
				t.Logf("Warning: Invalid trustedCallerSA format for fuzz input: %s", trustedCallerSA)
			}
		}
		server.nodeAuthorizer = NewNodeAuthorizer(fakeKubeClient, "", trustedAccounts)

		// 5. Request Setup
		p := &peer.Peer{Addr: &net.IPAddr{IP: net.IPv4(192, 168, 1, 1)}, AuthInfo: credentials.TLSInfo{}}
		ctx := peer.NewContext(context.Background(), p)
		request := &pb.IstioCertificateRequest{Csr: csrData}

		if request.Metadata == nil {
			request.Metadata = &structpb.Struct{Fields: make(map[string]*structpb.Value)}
		}
		if impersonatedIdentityString != "" {
			request.Metadata.Fields[security.ImpersonatedIdentity] = structpb.NewStringValue(impersonatedIdentityString)
		}
		if certSignerString != "" {
			request.Metadata.Fields[security.CertSigner] = structpb.NewStringValue(certSignerString)
		}
		if len(request.Metadata.Fields) == 0 {
			request.Metadata = nil
		}

		// 6. Call server.CreateCertificate
		response, err := server.CreateCertificate(ctx, request)

		// 7. Initial Result Processing
		s, _ := status.FromError(err)
		code := s.Code()

		// 8. Assertions
		if noAuthenticators {
			if code != codes.Unauthenticated {
				t.Errorf("Seed '%s': Expected Unauthenticated due to no authenticators, but got %v: %s", csrData, code, s.Message())
			}
			return
		}

		if authenticatorErrorMsg != "" {
			if code != codes.Unauthenticated {
				t.Errorf("Seed '%s': Expected Unauthenticated due to authenticatorErrorMsg ('%s'), but got %v: %s", csrData, authenticatorErrorMsg, code, s.Message())
			}
			return
		}

		// Specific seed checks for impersonation failures
		if csrData == "seed_impersonation_caller_not_trusted_csr" {
			if code != codes.Unauthenticated && code != codes.PermissionDenied {
				t.Errorf("Seed 'seed_impersonation_caller_not_trusted_csr': Expected Unauthenticated/PermissionDenied, got %v: %s", code, s.Message())
			}
			return
		}
		if csrData == "seed_impersonation_target_not_found_csr" {
			if code != codes.Unauthenticated && code != codes.PermissionDenied {
				t.Errorf("Seed 'seed_impersonation_target_not_found_csr': Expected Unauthenticated/PermissionDenied, got %v: %s", code, s.Message())
			}
			return
		}
		if csrData == "seed_impersonation_target_other_node_csr" {
			if code != codes.Unauthenticated && code != codes.PermissionDenied {
				t.Errorf("Seed 'seed_impersonation_target_other_node_csr': Expected Unauthenticated/PermissionDenied, got %v: %s", code, s.Message())
			}
			return
		}
		if csrData == "seed_impersonation_target_sa_mismatch_csr" {
			if code != codes.Unauthenticated && code != codes.PermissionDenied {
				t.Errorf("Seed 'seed_impersonation_target_sa_mismatch_csr': Expected Unauthenticated/PermissionDenied, got %v: %s", code, s.Message())
			}
			return
		}

		if caSignErrForFuzzLogic != nil { // Check error from mockCA.Sign (SignErr)
			expectedGRPCCode := getExpectedGRPCCodeForCAError(caErrorCondition)
			if code != expectedGRPCCode {
				t.Errorf("Seed '%s': Expected code %v due to caErrorCondition '%s', but got %v: %s", csrData, expectedGRPCCode, caErrorCondition, code, s.Message())
			}
			return
		}

		if certSignerString != "" && caSignWithCertChainError { // Check error from mockCA.SignWithCertChain
			if code != codes.Internal { // Assuming SignWithCertChainErr results in Internal
				t.Errorf("Seed '%s': Expected Internal error due to caSignWithCertChainError, but got %v: %s", csrData, code, s.Message())
			}
			return
		}

		if code != codes.OK {
			if code == codes.InvalidArgument {
				// Log for unexpected InvalidArgument specifically for seeds that should otherwise pass or have specific failures.
				if csrData == "seed_impersonation_success_csr" ||
				   csrData == "seed_custom_signer_success_csr" ||
				   csrData == "seed_basic_success_csr" {
					t.Errorf("Seed '%s': Expected OK, but got InvalidArgument: %s", csrData, s.Message())
				} else {
					// For other seeds, or truly random CSR data, InvalidArgument might be acceptable.
					t.Logf("Seed '%s': Received InvalidArgument: %s. This might be due to fuzzed CSR content.", csrData, s.Message())
				}
			} else {
				t.Errorf("Seed '%s': Expected OK or InvalidArgument, but got %v: %s", csrData, code, s.Message())
			}
		} else if response == nil || response.CertChain == nil {
			t.Errorf("Seed '%s': Expected a valid response with cert chain when code is OK, but got nil response or cert chain", csrData)
		} else {
			var expectedCertChainForValidation []string
			if certSignerString != "" && !caSignWithCertChainError {
				if caRespCertChainString != "" {
					expectedCertChainForValidation = strings.Split(caRespCertChainString, "|")
				} else {
					expectedCertChainForValidation = []string{}
				}
			} else {
				if len(signedCertData) > 0 {
					expectedCertChainForValidation = append(expectedCertChainForValidation, string(signedCertData))
				}
				if len(certChainData) > 0 {
					expectedCertChainForValidation = append(expectedCertChainForValidation, string(certChainData))
				}
				if len(rootCertData) > 0 {
					expectedCertChainForValidation = append(expectedCertChainForValidation, string(rootCertData))
				}
			}

			if len(response.CertChain) != len(expectedCertChainForValidation) {
				t.Errorf("Seed '%s': Expecting cert chain length to be (%d) but got (%d)",
					csrData, len(expectedCertChainForValidation), len(response.CertChain))
			}
			for i, v := range response.CertChain {
				if v != expectedCertChainForValidation[i] {
					t.Errorf("Seed '%s': Expecting cert to be (%s) but got (%s) at position [%d] of cert chain.",
						csrData, expectedCertChainForValidation[i], v, i)
				}
			}

			if code == codes.OK && impersonatedIdentityString != "" {
				// This logging and validation should only happen if impersonation was intended AND successful.
				// The success is determined by code == codes.OK and the fact that impersonation failure seeds returned earlier.
				t.Logf("FuzzTest [Seed CSR: %s]: Validating SANs for successful impersonation of '%s'.", csrData, impersonatedIdentityString)
				if len(response.CertChain) == 0 {
					t.Fatalf("Seed '%s': CertChain is empty, cannot validate SAN for impersonation", csrData)
				}
				leafCertPem := response.CertChain[0]
				block, _ := pem.Decode([]byte(leafCertPem))
				if block == nil {
					t.Fatalf("Seed '%s': Failed to decode PEM block from leaf certificate", csrData)
				}
				cert, errParse := x509.ParseCertificate(block.Bytes)
				if errParse != nil {
					t.Fatalf("Seed '%s': Failed to parse leaf certificate: %v", csrData, errParse)
				}

				if len(cert.URIs) != 1 {
					t.Errorf("Seed '%s': Expected exactly one URI SAN for impersonated cert, got %d", csrData, len(cert.URIs))
				} else {
					sanURI := cert.URIs[0].String()
					if sanURI != impersonatedIdentityString {
						t.Errorf("Seed '%s': Expected SAN URI '%s', got '%s'", csrData, impersonatedIdentityString, sanURI)
					}
				}
			}
		}
	})
}
