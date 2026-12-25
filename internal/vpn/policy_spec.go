package vpn

import (
	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
)

// PolicyRules turns the spec of a LabGroupAccessPolicy into the rules BuildAccessRules works with. A rule with an unknown action is left out.
func PolicyRules(policy *laboratoryv1alpha1.LabGroupAccessPolicy) []AccessPolicyRule {
	rules := make([]AccessPolicyRule, 0, len(policy.Spec.Rules))
	for _, rule := range policy.Spec.Rules {
		var action AccessAction
		switch rule.Action {
		case laboratoryv1alpha1.LabGroupAccessAllow:
			action = AccessAllow
		case laboratoryv1alpha1.LabGroupAccessDeny:
			action = AccessDeny
		default:
			continue
		}
		var include []Include
		for _, in := range rule.Include {
			include = append(include, Include{Host: int(in.Host), Prefix: int(in.Prefix)})
		}
		rules = append(rules, AccessPolicyRule{Action: action, ClientNames: rule.ClientNames, LabNames: rule.LabNames, GatewayNames: rule.GatewayNames, Include: include})
	}
	return rules
}
