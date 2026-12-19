package resolver

import "context"

// DNSAnswerPolicy limits answers for an opted-in, transparently hijacked DNS request.
// The empty Mode inherits the configured DNS enhancement mode. IPv6 is either
// "off" or "fake-ip"; a synthetic IPv6 answer requires IPv6Reachable as well.
type DNSAnswerPolicy struct {
	Mode          string
	IPv6          string
	IPv6Reachable bool
}

type dnsAnswerPolicyKey struct{}

func WithDNSAnswerPolicy(ctx context.Context, policy DNSAnswerPolicy) context.Context {
	return context.WithValue(ctx, dnsAnswerPolicyKey{}, policy)
}

// WithDNSAnswerPolicyFromFunc obtains the policy for each request, allowing a
// persistent DNS TCP connection to observe changes in IPv6 reachability.
func WithDNSAnswerPolicyFromFunc(ctx context.Context, policy func() DNSAnswerPolicy) context.Context {
	return context.WithValue(ctx, dnsAnswerPolicyKey{}, policy)
}

func DNSAnswerPolicyFromContext(ctx context.Context) (DNSAnswerPolicy, bool) {
	switch policy := ctx.Value(dnsAnswerPolicyKey{}).(type) {
	case DNSAnswerPolicy:
		return policy, true
	case func() DNSAnswerPolicy:
		return policy(), true
	default:
		return DNSAnswerPolicy{}, false
	}
}
