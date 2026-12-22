package wallet

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
)

func (g *gateway) manage(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := sha256.Sum256([]byte(r.Header.Get("X-Wallet-Admin-Token")))
		if r.Header.Get("Origin") != "" || subtle.ConstantTimeCompare(g.admin[:], token[:]) != 1 {
			writeError(w, 401, "management_auth_required")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		handler(w, r)
	}
}
func managementJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" || r.Header.Get("Content-Encoding") != "" {
		writeError(w, 400, "application_json_required")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		writeError(w, 400, "invalid_management_request")
		return false
	}
	if d.Decode(new(any)) != io.EOF {
		writeError(w, 400, "single_json_object_required")
		return false
	}
	return true
}
func sendJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(value)
}

func (g *gateway) managementRoutes(mux *http.ServeMux) {
	if g.config.Recovery.AdminTokenEnv != "" {
		mux.HandleFunc("GET /wallet/progress/{session}", g.manage(func(w http.ResponseWriter, r *http.Request) {
			session := r.PathValue("session")
			status := g.runtime.status(session)
			task, err := g.ledger.taskStatus(session)
			if err != nil || task == nil {
				writeError(w, 404, "task_unavailable")
				return
			}
			sendJSON(w, struct {
				Task    *TaskStatus   `json:"task"`
				Runtime RuntimeStatus `json:"runtime"`
			}{task, status})
		}))
		mux.HandleFunc("POST /wallet/progress", g.manage(func(w http.ResponseWriter, r *http.Request) {
			var e ProgressEvidence
			if !managementJSON(w, r, &e) {
				return
			}
			if err := g.runtime.progress(e); err != nil {
				writeError(w, 409, err.Error())
				return
			}
			sendJSON(w, map[string]bool{"recorded": true})
		}))
		mux.HandleFunc("GET /wallet/runtime", g.manage(func(w http.ResponseWriter, r *http.Request) {
			s, err := g.ledger.Status()
			if err != nil {
				writeError(w, 503, "ledger_unavailable")
				return
			}
			sendJSON(w, struct {
				Status
				Runtime RuntimeStatus `json:"runtime"`
			}{s, g.runtime.status("")})
		}))
		mux.HandleFunc("GET /wallet/attempts/{id}", g.manage(func(w http.ResponseWriter, r *http.Request) {
			a, err := g.ledger.Attempt(r.PathValue("id"))
			if err != nil {
				writeError(w, 404, "attempt_not_found")
				return
			}
			sendJSON(w, a)
		}))
		mux.HandleFunc("GET /wallet/attempts", g.manage(func(w http.ResponseWriter, r *http.Request) {
			limit := 50
			if raw := r.URL.Query().Get("limit"); raw != "" {
				n, err := strconv.Atoi(raw)
				if err != nil {
					writeError(w, 400, "invalid_limit")
					return
				}
				limit = n
			}
			list, err := g.ledger.Attempts(r.URL.Query().Get("after"), limit)
			if err != nil {
				writeError(w, 400, "attempt_query_failed")
				return
			}
			sendJSON(w, list)
		}))
		mux.HandleFunc("POST /wallet/reconcile", g.manage(func(w http.ResponseWriter, r *http.Request) {
			var cmd Correction
			if !managementJSON(w, r, &cmd) {
				return
			}
			if err := g.runtime.reconcile(cmd); err != nil {
				writeError(w, 409, err.Error())
				return
			}
			sendJSON(w, map[string]bool{"reconciled": true})
		}))
		mux.HandleFunc("POST /wallet/runtime/resume", g.manage(func(w http.ResponseWriter, r *http.Request) {
			var cmd ResumeCommand
			if !managementJSON(w, r, &cmd) {
				return
			}
			state, err := g.runtime.resume(cmd)
			if err != nil {
				writeError(w, 409, err.Error())
				return
			}
			sendJSON(w, state)
		}))
	}
	if g.config.Plugin.Enabled {
		mux.HandleFunc("GET /wallet/plugin/events", func(w http.ResponseWriter, r *http.Request) {
			session, ok := g.identify(r)
			if !ok {
				writeError(w, 401, "wallet_session_required")
				return
			}
			var after uint64
			if raw := r.URL.Query().Get("after"); raw != "" {
				n, err := strconv.ParseUint(raw, 10, 64)
				if err != nil {
					writeError(w, 400, "invalid_cursor")
					return
				}
				after = n
			}
			w.Header().Set("Cache-Control", "no-store")
			sendJSON(w, g.runtime.pluginEvents(session, r.URL.Query().Get("instance_id"), after))
		})
	}
}
