package openpgp

// Check holds the identity to the rule that [PlanAdoption] holds each new user ID to, and returns its
// refusal (an [ErrParams]) or nil. A ceremony that builds the parameters of an adoption from wanted files
// asks it first, so that it can say which wanted user ID breaks the rule of the text. The text of an error
// holds no byte of the identity.
func (n NewIdentity) Check() error { return n.check() }
