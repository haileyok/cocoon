package server

import "github.com/labstack/echo/v4"

type ComAtprotoServerDescribeServerResponseLinks struct {
	PrivacyPolicy  *string `json:"privacyPolicy,omitempty"`
	TermsOfService *string `json:"termsOfService,omitempty"`
}

type ComAtprotoServerDescribeServerResponseContact struct {
	Email string `json:"email"`
}

type ComAtprotoServerDescribeServerResponse struct {
	InviteCodeRequired        bool                                          `json:"inviteCodeRequired"`
	PhoneVerificationRequired bool                                          `json:"phoneVerificationRequired"`
	AvailableUserDomains      []string                                      `json:"availableUserDomains"`
	Links                     ComAtprotoServerDescribeServerResponseLinks   `json:"links"`
	Contact                   ComAtprotoServerDescribeServerResponseContact `json:"contact"`
	Did                       string                                        `json:"did"`
	BlobUploadLimit           int64                                         `json:"blobUploadLimit"`
}

func (s *Server) handleDescribeServer(e echo.Context) error {
	return e.JSON(200, ComAtprotoServerDescribeServerResponse{
		InviteCodeRequired:        s.config.RequireInvite,
		PhoneVerificationRequired: false,
		AvailableUserDomains:      s.handleDomains(),
		Links: ComAtprotoServerDescribeServerResponseLinks{
			PrivacyPolicy:  nil,
			TermsOfService: nil,
		},
		Contact: ComAtprotoServerDescribeServerResponseContact{
			Email: s.config.ContactEmail,
		},
		Did:             s.config.Did,
		BlobUploadLimit: s.blobUploadLimit(),
	})
}
