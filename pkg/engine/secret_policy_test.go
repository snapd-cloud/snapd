package engine

import "testing"

// TestCallbackSecretPolicy checks size negotiation independently of API inputs.
//
// Purpose: Enforce preset order and fail closed for unsupported sizes.
// Inputs: Representative secret policies.
// Outputs: Fails on incorrect length or error.
func TestCallbackSecretPolicy(t *testing.T) {
	for _, tt := range []struct {
		policy []int
		want   int
	}{{[]int{64, 36}, 64}, {[]int{36, 64}, 36}, {nil, 64}, {[]int{16}, 0}} {
		s, err := callbackSecret(tt.policy)
		if len(s) != tt.want || (err != nil) != (tt.want == 0) {
			t.Fatal("unexpected secret policy result")
		}
	}
}
