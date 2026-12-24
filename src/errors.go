package k9crypt

import "errors"

// OptionError marks invalid caller-provided options. Unlike payload failures,
// it carries no payload information and keeps its specific message.
type OptionError struct {
	message string
}

func (e *OptionError) Error() string {
	return e.message
}

func optionError(message string) error {
	return &OptionError{message: message}
}

func isOptionError(err error) bool {
	var target *OptionError
	return errors.As(err, &target)
}

func fail(err error, message string) error {
	if isOptionError(err) {
		return err
	}

	return errors.New(message)
}
