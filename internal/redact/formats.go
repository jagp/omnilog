package redact

import "strings"

// prefix is a token format that a vendor marks with fixed first characters.
type prefix struct {
	s    string
	min  int8 // characters needed after the prefix
	sure bool // no need to check that the rest looks random
	kind string
}

// Each prefix ends in a space here, which text() takes off. The compiler lays short strings
// side by side, and without the spaces the program itself would hold what looks like a key:
// GitHub refused to take it.
var prefixes = [...]prefix{
	{"AKIA ", 12, true, "aws-key-id"}, {"ASIA ", 12, true, "aws-key-id"}, {"ABIA ", 12, true, "aws-key-id"}, {"ACCA ", 12, true, "aws-key-id"},
	{"ABSK ", 40, true, "aws-bedrock-key"}, {"bedrock-api-key- ", 20, true, "aws-bedrock-key"},
	{"AIza ", 30, true, "google-api-key"}, {"GOCSPX- ", 20, true, "google-oauth-secret"}, {"ya29. ", 20, true, "google-oauth-token"},
	{"GOOG1E ", 20, true, "google-hmac-key"}, {"1//0 ", 30, false, "google-refresh-token"}, {"AQ.Ab8 ", 20, true, "google-api-key"},
	{"ghp_ ", 16, true, "github-token"}, {"gho_ ", 16, true, "github-token"}, {"ghu_ ", 16, true, "github-token"},
	{"ghs_ ", 16, true, "github-token"}, {"ghr_ ", 16, true, "github-token"}, {"github_pat_ ", 16, true, "github-token"},
	{"glpat- ", 15, true, "gitlab-token"}, {"gldt- ", 15, true, "gitlab-token"}, {"glrt- ", 15, true, "gitlab-token"},
	{"glcbt- ", 15, true, "gitlab-token"}, {"glptt- ", 15, true, "gitlab-token"}, {"glft- ", 15, true, "gitlab-token"},
	{"glimt- ", 15, true, "gitlab-token"}, {"glagent- ", 15, true, "gitlab-token"}, {"gloas- ", 15, true, "gitlab-token"},
	{"glsoat- ", 15, true, "gitlab-token"}, {"glffct- ", 15, true, "gitlab-token"}, {"GR1348941 ", 15, true, "gitlab-token"},
	{"ATBB ", 20, false, "bitbucket-token"}, {"ATATT3 ", 20, true, "atlassian-token"}, {"ATCTT3 ", 20, true, "atlassian-token"},
	{"xoxb- ", 8, true, "slack-token"}, {"xoxp- ", 8, true, "slack-token"}, {"xoxa- ", 8, true, "slack-token"},
	{"xoxr- ", 8, true, "slack-token"}, {"xoxs- ", 8, true, "slack-token"}, {"xoxo- ", 8, true, "slack-token"},
	{"xoxc- ", 8, true, "slack-token"}, {"xoxd- ", 8, true, "slack-token"}, {"xoxe- ", 8, true, "slack-token"},
	{"xoxe.xoxp- ", 8, true, "slack-token"}, {"xapp- ", 8, true, "slack-token"}, {"xwfp- ", 8, true, "slack-token"},
	{"sk_live_ ", 10, true, "stripe-key"}, {"sk_test_ ", 10, true, "stripe-key"}, {"rk_live_ ", 10, true, "stripe-key"},
	{"rk_test_ ", 10, true, "stripe-key"}, {"pk_live_ ", 10, true, "stripe-key"}, {"pk_test_ ", 10, true, "stripe-key"},
	{"whsec_ ", 10, true, "webhook-secret"}, {"sq0atp- ", 15, true, "square-token"}, {"sq0csp- ", 15, true, "square-secret"},
	{"EAAA ", 50, false, "square-token"}, {"EAAC ", 50, false, "facebook-token"}, {"EAA ", 80, false, "facebook-token"},
	{"access_token$ ", 20, true, "paypal-token"}, {"rzp_live_ ", 10, true, "razorpay-key"}, {"rzp_test_ ", 10, true, "razorpay-key"},
	{"FLWSECK ", 10, true, "flutterwave-key"}, {"shpat_ ", 16, true, "shopify-token"}, {"shpca_ ", 16, true, "shopify-token"},
	{"shppa_ ", 16, true, "shopify-token"}, {"shpss_ ", 16, true, "shopify-token"}, {"shpua_ ", 16, true, "shopify-token"},
	{"sk-ant- ", 10, true, "anthropic-key"}, {"sk-proj- ", 10, true, "openai-key"}, {"sk-svcacct- ", 10, true, "openai-key"},
	{"sk-admin- ", 10, true, "openai-key"}, {"sk-or- ", 12, true, "openrouter-key"}, {"sk- ", 16, false, "ai-api-key"},
	{"sess- ", 20, false, "openai-session"}, {"hf_ ", 20, false, "huggingface-token"}, {"api_org_ ", 20, true, "huggingface-token"},
	{"gsk_ ", 20, false, "groq-key"}, {"xai- ", 20, false, "xai-key"}, {"r8_ ", 20, false, "replicate-token"},
	{"pplx- ", 20, false, "perplexity-key"}, {"nvapi- ", 20, true, "nvidia-key"}, {"fw_ ", 20, false, "fireworks-key"},
	{"tgp_v1_ ", 20, true, "together-key"}, {"csk- ", 20, false, "cerebras-key"}, {"voy- ", 20, false, "voyage-key"}, {"pa- ", 30, false, "voyage-key"},
	{"tvly- ", 15, false, "tavily-key"}, {"fc- ", 24, false, "firecrawl-key"}, {"lsv2_ ", 20, true, "langsmith-key"}, {"pcsk_ ", 20, true, "pinecone-key"},
	{"npm_ ", 20, false, "npm-token"}, {"pypi- ", 20, false, "pypi-token"}, {"rubygems_ ", 20, false, "rubygems-key"},
	{"cio ", 32, false, "crates-token"}, {"oy2 ", 40, false, "nuget-key"}, {"dckr_pat_ ", 15, true, "docker-token"},
	{"dckr_oat_ ", 15, true, "docker-token"}, {"dckr_ ", 15, false, "docker-token"}, {"jfrt@ ", 10, false, "jfrog-token"}, {"AKCp ", 40, false, "jfrog-token"},
	{"cmVmdGtu ", 20, true, "jfrog-token"}, {"sgp_ ", 20, false, "sourcegraph-token"}, {"CCIPAT_ ", 10, true, "circleci-token"},
	{"CCIPRJ_ ", 10, true, "circleci-token"}, {"bkua_ ", 15, true, "buildkite-token"}, {"dop_v1_ ", 20, true, "digitalocean-token"},
	{"doo_v1_ ", 20, true, "digitalocean-token"}, {"dor_v1_ ", 20, true, "digitalocean-token"}, {"dapi ", 32, false, "databricks-token"},
	{"dose ", 32, false, "databricks-token"}, {"HRKU- ", 20, true, "heroku-key"}, {"rnd_ ", 20, false, "render-key"}, {"vcp_ ", 20, false, "vercel-token"},
	{"nfp_ ", 20, false, "netlify-token"}, {"fo1_ ", 20, false, "fly-token"}, {"fm2_ ", 20, false, "fly-token"}, {"FlyV1 ", 10, false, "fly-token"},
	{"sbp_ ", 20, false, "supabase-token"}, {"sb_secret_ ", 15, true, "supabase-key"}, {"pscale_tkn_ ", 15, true, "planetscale-token"},
	{"pscale_pw_ ", 15, true, "planetscale-password"}, {"pscale_oauth_ ", 15, true, "planetscale-token"}, {"ntn_ ", 20, false, "notion-token"},
	{"secret_ ", 30, false, "notion-token"}, {"lin_api_ ", 15, true, "linear-key"}, {"lin_oauth_ ", 15, true, "linear-token"},
	{"figd_ ", 20, false, "figma-token"}, {"dt0c01. ", 20, true, "dynatrace-token"}, {"dt0s01. ", 20, true, "dynatrace-token"},
	{"NRAK- ", 15, true, "newrelic-key"}, {"NRAA- ", 15, true, "newrelic-key"}, {"NRII- ", 15, true, "newrelic-key"}, {"NRJS- ", 12, true, "newrelic-key"},
	{"glsa_ ", 15, true, "grafana-token"}, {"glc_ ", 20, false, "grafana-token"}, {"sntrys_ ", 15, true, "sentry-token"}, {"sntryu_ ", 15, true, "sentry-token"},
	{"PMAK- ", 20, true, "postman-key"}, {"phc_ ", 20, false, "posthog-key"}, {"phx_ ", 20, false, "posthog-key"}, {"ddapi_ ", 15, false, "datadog-key"},
	{"pul- ", 32, false, "pulumi-token"}, {"hvs. ", 15, true, "vault-token"}, {"hvb. ", 15, true, "vault-token"}, {"hvr. ", 15, true, "vault-token"},
	{"s. ", 24, false, "vault-token"}, {"dp.pt. ", 15, true, "doppler-token"}, {"dp.st. ", 15, true, "doppler-token"}, {"dp.ct. ", 15, true, "doppler-token"},
	{"dp.sa. ", 15, true, "doppler-token"}, {"ops_eyJ ", 20, true, "1password-token"}, {"A3- ", 25, false, "1password-key"},
	{"AGE-SECRET-KEY- ", 20, true, "age-key"}, {"age-secret-key- ", 20, true, "age-key"},
	{"SG. ", 20, true, "sendgrid-key"}, {"key- ", 32, false, "mailgun-key"}, {"re_ ", 20, false, "resend-key"}, {"xkeysib- ", 20, true, "brevo-key"},
	{"xsmtpsib- ", 20, true, "brevo-key"}, {"mlsn. ", 20, true, "mailersend-key"}, {"tskey- ", 12, true, "tailscale-key"},
	{"EZAK ", 30, true, "easypost-key"}, {"EZTK ", 30, true, "easypost-key"}, {"shippo_live_ ", 15, true, "shippo-token"}, {"shippo_test_ ", 15, true, "shippo-token"},
	{"duffel_live_ ", 15, true, "duffel-token"}, {"duffel_test_ ", 15, true, "duffel-token"}, {"live_ ", 30, false, "api-key"}, {"ico- ", 32, false, "intercom-token"},
	{"PMAT- ", 20, true, "postman-token"}, {"eyJhbGciOi ", 10, true, "jwt"}, {"eyJ0eXAiOi ", 10, true, "jwt"}, {"eyJraWQiOi ", 10, true, "jwt"}, {"eyJ ", 20, false, "jwt"},
	{"xprv ", 80, true, "wallet-key"}, {"yprv ", 80, true, "wallet-key"}, {"zprv ", 80, true, "wallet-key"}, {"tprv ", 80, true, "wallet-key"},
	{"figs_ ", 20, false, "figma-token"}, {"tfp_ ", 20, false, "typeform-token"}, {"waka_ ", 20, false, "wakatime-key"}, {"MII ", 60, false, "private-key"},
	{"CFPAT- ", 20, true, "contentful-token"}, {"patl ", 40, false, "airtable-token"}, {"syt_ ", 15, false, "matrix-token"}, {"PRIVATE-TOKEN- ", 10, false, "api-key"},
	{"rpa_ ", 20, false, "runpod-key"}, {"e2b_ ", 20, false, "e2b-key"}, {"ctx7sk- ", 15, false, "context7-key"}, {"apify_api_ ", 15, true, "apify-token"},
	{"BSA ", 24, false, "brave-key"}, {"SCW ", 17, false, "scaleway-key"}, {"LTAI ", 12, false, "alibaba-key"}, {"AKID ", 13, false, "tencent-key"}, {"t3BlbkFJ ", 10, true, "openai-key"},
}

// format looks for a vendor token that starts at i, inside a run ending at j.
func (sc *scanner) format(i, j int) (end int) {
	s := sc.s
	for _, k := range prefixAt[s[i]] {
		q := prefixes[k]
		q.s = q.s[:len(q.s)-1] // the space, see above
		p := &q
		if len(p.s) > j-i && !(strings.IndexByte(p.s, '.') > 0 || strings.IndexByte(p.s, '$') > 0 || strings.IndexByte(p.s, '@') > 0) || !strings.HasPrefix(s[i:], p.s) {
			continue
		}
		e := i + len(p.s)
		body := e
		for e < len(s) {
			c := s[e]
			if class[c]&cIdent != 0 {
				e++
			} else if (c == '.' || c == '%' || c == '~' || c == '+' || c == '/' || c == '$') && e+1 < len(s) && isAlnum(s[e+1]) && (c == '.' || p.kind != "github-token") {
				if c == '.' && !(p.sure || p.kind == "jwt") || c == '/' && p.min < 24 {
					break
				}
				e++
			} else {
				break
			}
		}
		for x := 0; e < len(s) && s[e] == '=' && x < 2; x++ {
			e++
		}
		if p.kind == "atlassian-token" && s[e-1] == '=' {
			for e < len(s) && class[s[e]]&cHex != 0 {
				e++
			}
		}
		if e-body < int(p.min) {
			continue
		}
		v := s[i:e]
		if len(p.s) == 4 && p.kind == "aws-key-id" {
			if len(v) > 24 || classesIn(v)&(cLower|cDigit) != cDigit && !strings.HasSuffix(v, "EXAMPLE") {
				continue
			}
		}
		if p.s == "eyJ" {
			if d := decode64(strings.SplitN(v, ".", 2)[0]); len(d) < 4 || !printable(d) || strings.Count(v, ".") != 2 {
				continue
			}
		}
		if p.s == "MII" {
			if d := decode64(s[i : i+(e-i)/4*4]); !privateDER(d) {
				continue
			}
		}
		if !p.sure && !tail(s[body:e]) {
			continue
		}
		if allSame(s[body:e]) || strings.HasPrefix(s[e:], "...") || strings.Contains(s[body:e], "xxxxxxxx") || strings.Contains(s[body:e], "XXXXXXXX") {
			continue
		}
		sc.add(i, e, p.kind, true)
		return e
	}
	return 0
}

// tail reports whether what follows a prefix is random rather than more words.
func tail(t string) bool {
	if hexOnly(t) {
		return classesIn(t)&cDigit != 0 && classesIn(t)&(cUpper|cLower) != 0 && len(t) >= 16
	}
	return score(t) > 60
}

// keyBlock handles "-----BEGIN ...": it redacts the body of a private key and returns
// the end of any block, public ones included.
func (sc *scanner) keyBlock(i int) int {
	s := sc.s
	h := i + len("-----BEGIN ")
	lim := min(len(s), h+80)
	he := strings.Index(s[h:lim], "-----")
	if he < 0 {
		// "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----" and damaged headers
		he = strings.IndexByte(s[h:lim], '\n')
		if he < 0 || !strings.Contains(s[h:h+he], "PRIVATE") {
			return 0
		}
	} else {
		he += 5
	}
	title := s[h : h+he]
	body := h + he
	private := strings.Contains(title, "PRIVATE") || strings.Contains(title, "SECRET") || strings.Contains(title, "Static key")
	end, after := 0, 0
	if e := strings.Index(s[body:min(len(s), body+1<<17)], "-----END"); e >= 0 {
		end = body + e
		after = end + 8
	} else {
		end = body
		for end < len(s) && (class[s[end]]&cTok != 0 || strings.IndexByte("=\\\r\n\t ,:", s[end]) >= 0) {
			end++
		}
		after = end
	}
	if !private {
		return after
	}
	for body < end && (s[body] <= ' ' || s[body] == '\\' || strings.IndexByte("\"'+,.|`>#", s[body]) >= 0 || s[body] == 'n' && s[body-1] == '\\' || s[body] == 'r' && s[body-1] == '\\') {
		body++
	}
	last := end
	for last > body && (s[last-1] <= ' ' || strings.IndexByte("\\\"'+,.|`>#", s[last-1]) >= 0 || (s[last-1] == 'n' || s[last-1] == 'r') && last-2 >= body && s[last-2] == '\\') {
		last--
	}
	if last-body < 16 || strings.HasPrefix(s[body:], phOpen) {
		return after
	}
	sp := span{s: body, e: last, kind: "private-key", global: last-body < 8192}
	// Single lines of the key, for output that shows only part of it.
	for p, n := body, 0; p < last && n < 200; {
		q := p
		for q < last && class[s[q]]&cTok != 0 || q < last && s[q] == '=' {
			q++
		}
		if q-p >= 24 {
			sp.more = append(sp.more, s[p:q])
			n++
		}
		p = q + 1
	}
	sc.spans = append(sc.spans, sp)
	return after
}

// crypt recognises password hashes such as $2b$10$..., $6$salt$... and $argon2id$...
func (sc *scanner) crypt(i int) int {
	s := sc.s
	j := i + 1
	for j < len(s) && j-i < 16 && (isAlnum(s[j]) || s[j] == '-') {
		j++
	}
	if j >= len(s) || s[j] != '$' || j == i+1 {
		return 0
	}
	switch id := s[i+1 : j]; {
	case id == "1" || id == "2" || id == "2a" || id == "2b" || id == "2x" || id == "2y" || id == "5" || id == "6" || id == "7" || id == "y" || id == "gy" || id == "apr1" || id == "P" || id == "H" || id == "sha1" || id == "md5" || id == "scrypt" || id == "bcrypt-sha256":
	case strings.HasPrefix(id, "argon2") || strings.HasPrefix(id, "pbkdf2"):
	default:
		return 0
	}
	for j < len(s) && (class[s[j]]&cTok != 0 || strings.IndexByte("$./=,", s[j]) >= 0) {
		j++
	}
	for j > i && (s[j-1] == ',' || s[j-1] == '.' && j-i < 60) {
		j--
	}
	if j-i < 20 || strings.Count(s[i+1:j], "$") < 2 && s[i+2] == '$' && class[s[i+1]]&cDigit != 0 {
		return 0
	}
	sc.add(i, j, "password-hash", true)
	return j
}
