package wallet

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
)

type upstreamRejection struct {
	status int
	reason string
}

func (e *upstreamRejection) Error() string { return e.reason }

func modifyWalletResponse(response *http.Response, run *runningRequest, protocol provider, req preparedRequest, outcome *sample) error {
	body := &onceBody{ReadCloser: response.Body}
	response.Body = body
	run.attach(body)
	contentType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode >= 300 || response.Header.Get("Content-Encoding") != "" ||
		req.stream && contentType != "text/event-stream" || !req.stream && contentType != "application/json" {
		status := http.StatusBadGateway
		if response.StatusCode >= 400 {
			status = response.StatusCode
		}
		return &upstreamRejection{status, "upstream_response_unsettled"}
	}
	// No upstream cookies, redirection hints or fabricated terminal trailers.
	response.Header.Del("Set-Cookie")
	response.Header.Del("Alt-Svc")
	response.Trailer = nil
	response.Header.Del("Trailer")
	if req.stream {
		response.Header.Del("Content-Length")
		response.ContentLength = -1
		response.Header.Set("Cache-Control", "no-store")
		response.Body = newGuardedStream(body, run, protocol, req, outcome)
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(&observedReader{body: body, request: run}, maxBody+1))
	body.Close()
	if err != nil || len(raw) > maxBody || !json.Valid(raw) {
		return &upstreamRejection{http.StatusBadGateway, "invalid_upstream_response"}
	}
	model := req.price.ReportedModel
	if model == "" {
		model = req.model
	}
	var reply providerReply
	if req.restricted && !validProbeResponse(raw, false) {
		return &upstreamRejection{http.StatusBadGateway, "recovery_response_rejected"}
	}
	if json.Unmarshal(raw, &reply) == nil {
		if u, ok := reply.usage(protocol, model); ok {
			if cost, ok := u.amount(req.price, protocol); ok {
				run.update(RuntimeReport{ReportedInput: u.totalInput(), CachedInput: u.Read, ReportedOutput: u.Output, EstimatedTokens: u.Output, EstimatedCost: cost, StreamBytes: int64(len(raw))})
				if err := run.accountProgress(); err != nil {
					return err
				}
				if err := run.complete(cost, u.totalInput() > req.price.InputBound || u.Output > req.output); err != nil {
					return err
				}
				outcome.cost, outcome.input = cost, u.totalInput()
			}
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	response.ContentLength = int64(len(raw))
	response.Header.Set("Content-Length", strconv.Itoa(len(raw)))
	return nil
}
