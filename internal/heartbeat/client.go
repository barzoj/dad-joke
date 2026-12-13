package heartbeat

import (
	"net/http"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/agenthttp"
)

func newHTTPClient() *http.Client {
	return agenthttp.NewClient()
}

func bearerEditor(token string) agentapi.RequestEditorFn {
	return agenthttp.BearerEditor(token)
}

// newAgentClient builds a generated AgentAPI client against backendURL.
func newAgentClient(backendURL string, httpClient *http.Client) (*agentapi.ClientWithResponses, error) {
	if httpClient == nil {
		httpClient = newHTTPClient()
	}
	return agentapi.NewClientWithResponses(backendURL, agentapi.WithHTTPClient(httpClient))
}
