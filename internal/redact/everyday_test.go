package redact

import (
	"strings"
	"testing"
)

// Commands, outputs, search patterns and descriptions of ordinary coding sessions, one per
// line (\n stands for a line break). None may be changed.
const everyday = `git status --short
git add -A && git commit -m "Fix password hashing regression in login flow"
git log --oneline -20
git log --format='%H %an %s' -5
git show a94a8fe5ccb19ba61c4c0873d391e987982fbbd3 --stat
git cherry-pick a94a8fe5ccb19ba61c4c0873d391e987982fbbd3
git rebase -i origin/main --autosquash
git push -u origin feature/token-refresh
git push origin HEAD:refs/for/main
git checkout -b bugfix/PROJ-1234-reset-password-email
git diff --name-only main...HEAD | xargs grep -l password
git stash push -m "wip: auth middleware" && git pull --rebase
git worktree add ../app-hotfix hotfix/2.3.1
git remote add upstream git@github.com:acme/app.git
git clone --depth 1 https://github.com/golang/go.git /tmp/go
git blame -L 10,20 src/auth/session.ts
git config --global user.email "dev@example.com"
git -c user.name=bob -c user.email=bob@example.com commit --allow-empty -m trigger
git reset --hard origin/develop
git tag -a v1.4.2 -m "Release v1.4.2" && git push --tags
npm install --save-dev jest@29.7.0 @types/node@20.11.5
npm run build -- --mode production
npm test -- --testPathPattern=auth --coverage
npx prettier --write "src/**/*.{ts,tsx}"
npx eslint . --ext .ts,.tsx --max-warnings 0
npx create-react-app my-app --template typescript
npx playwright test tests/login.spec.ts --project=chromium
yarn workspace @acme/ui add react-hook-form@^7.49.3
pnpm -r --filter ./packages/* run lint
node -e "console.log(require('./package.json').version)"
node --inspect-brk dist/server.js --port 3000
python -m venv .venv && source .venv/bin/activate
python -m pytest tests/test_auth.py -k "test_login or test_token" -x -q
python3 manage.py makemigrations accounts && python3 manage.py migrate
pip install -r requirements.txt --no-cache-dir
pip install 'requests>=2.31,<3' pydantic==2.5.3
uv pip compile pyproject.toml -o requirements.lock
ruff check --fix . && mypy --strict src/
go test ./internal/... -run 'TestToken|TestPassword' -count=1 -race
go build -ldflags "-s -w -X main.version=1.2.3" -o bin/app ./cmd/app
go mod tidy && go vet ./...
go get golang.org/x/crypto@v0.17.0
cargo build --release --target x86_64-unknown-linux-musl
cargo test --workspace -- --nocapture auth::tests
rustup target add wasm32-unknown-unknown
mvn -q -DskipTests package -pl services/auth -am
./gradlew :app:assembleDebug --stacktrace
dotnet test --filter "FullyQualifiedName~PasswordHasherTests"
bundle exec rspec spec/models/user_spec.rb:42
composer require symfony/password-hasher
php artisan make:migration add_reset_token_to_users_table
docker build -t acme/api:1.4.2 -f docker/Dockerfile .
docker run --rm -it -p 8080:80 -v "$PWD:/app" -w /app node:20-alpine sh
docker run -d --name redis -p 6379:6379 redis:7-alpine
docker run -u 1000:1000 -p 3000:3000 acme/web:latest
docker compose up -d --build && docker compose logs -f api
docker exec -it app_db_1 psql -U postgres -d app -c "\dt"
docker ps --format '{{.Names}} {{.Status}}'
docker inspect --format '{{.State.Health.Status}}' app_db_1
kubectl get pods -n staging -o wide
kubectl logs deploy/auth-service -n prod --tail=100
kubectl describe pod auth-6d4cf56db6-x7k2p -n prod
kubectl apply -f k8s/secrets/sealed-secret.yaml --dry-run=client
kubectl get secret app-tls -n prod -o yaml > /dev/null
kubectl rollout restart deployment/token-service
helm upgrade --install app ./chart -f values.staging.yaml --set image.tag=1.4.2
helm template ./chart --set auth.enabled=true --debug
terraform plan -var-file=env/staging.tfvars -out=plan.out
terraform fmt -recursive && terraform validate
aws s3 sync ./dist s3://acme-web-staging --delete
aws secretsmanager list-secrets --query 'SecretList[].Name'
aws sts get-caller-identity
gcloud run deploy api --image gcr.io/acme/api:1.4.2 --region europe-west1
az group list --output table
curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:3000/health
curl -X POST http://localhost:8080/api/login -H 'Content-Type: application/json' -d @fixtures/login.json
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/me
wget -qO- https://example.com/releases/latest | jq -r .tag_name
ssh -i ~/.ssh/id_ed25519 deploy@10.0.0.5 'sudo systemctl restart nginx'
scp -r dist/ deploy@staging.example.com:/var/www/app
rsync -avz --delete ./public/ web@10.0.0.7:/srv/www/
mkdir -p src/components/auth && touch src/components/auth/PasswordInput.tsx
find . -name "*.ts" -not -path "*/node_modules/*" | xargs wc -l
grep -rn "resetPassword" src/ --include=*.ts
grep -rniE "(api[_-]?key|secret|token)" --include=*.py .
rg -n "useAuthToken|refreshToken" packages/web/src
sed -i 's/oldFunctionName/newFunctionName/g' src/utils/helpers.ts
sed -n '120,180p' internal/auth/token.go
awk -F: '{print $1}' /etc/passwd | sort | uniq -c
cat /etc/passwd | head -3
cat > config.json <<'EOF'\n{"port": 3000, "logLevel": "debug"}\nEOF
echo "export PATH=$HOME/.local/bin:$PATH" >> ~/.bashrc
echo "Done: $(date +%F)" | tee -a build.log
export NODE_ENV=test DATABASE_URL=postgres://localhost:5432/app_test
PORT=4000 LOG_LEVEL=debug npm start
psql -U postgres -h localhost -c "SELECT id, email, password_hash FROM users LIMIT 1;"
psql postgres://localhost/app_test -f db/schema.sql
sqlite3 dev.db ".schema users"
redis-cli -h localhost -p 6379 KEYS 'session:*'
mysql -u root app_test < db/seed.sql
openssl req -x509 -newkey rsa:4096 -nodes -keyout key.pem -out cert.pem -days 365 -subj "/CN=localhost"
openssl x509 -in cert.pem -noout -text
ssh-keygen -t ed25519 -C "dev@example.com" -f ~/.ssh/id_ed25519 -N ""
sha256sum dist/app.tar.gz > SHA256SUMS
tar -xzf node-v20.11.0-linux-x64.tar.gz -C /usr/local --strip-components=1
unzip -o build.zip -d out && ls -la out
ps aux | grep -v grep | grep node
lsof -i :3000 -t | xargs kill -9
systemctl status postgresql@15-main
journalctl -u nginx --since "10 min ago" --no-pager
chmod +x scripts/deploy.sh && ./scripts/deploy.sh staging
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run-all.ps1
Get-ChildItem -Recurse -Filter *.cs | Select-String "ConnectionString"
gh pr create --title "Add password strength meter" --body "Closes #123"
gh pr checks 456 --watch
gh run view 7890123456 --log-failed
gh api repos/acme/app/pulls/12/comments --jq '.[].body'
make lint test build VERSION=1.4.2
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
time ./bench --iterations 1000000 --seed 42
for f in *.png; do convert "$f" -resize 50% "small-$f"; done
trunk check --all && trunk fmt
omnilog verify && omnilog replay
Add password reset endpoint
Run the auth service tests
Check password length validation in the signup form
Find where tokens are refreshed
Update secret rotation docs and the token expiry default
Search for hardcoded credentials in config files
Install dependencies and build the project
Restart the login service and check the logs
Show the password policy settings page component
Verify that expired tokens are rejected with 401
Read the user authentication middleware
List open pull requests about the pass-through cache
Test the forgot password flow with an unknown user
Review how API keys are stored and hashed
Create a new branch for the keyboard shortcut fix
ok  \tgithub.com/acme/app/internal/auth\t0.312s
--- FAIL: TestPasswordReset (0.02s)\n    reset_test.go:41: got 401, want 200\nFAIL
PASS src/auth/__tests__/login.test.tsx (5.214 s)\n  ✓ shows an error for a wrong password (45 ms)\n  ✓ submits the token (12 ms)
Tests:       2 failed, 118 passed, 120 total\nSnapshots:   4 passed, 4 total\nTime:        12.345 s
=================== 34 passed, 2 skipped in 4.56s ===================
error TS2345: Argument of type 'string | undefined' is not assignable to parameter of type 'string'.
src/auth/token.ts(41,17): error TS2551: Property 'accessToken' does not exist on type 'Session'. Did you mean 'accessTokens'?
Traceback (most recent call last):\n  File "/app/auth/views.py", line 88, in login\n    user = authenticate(request, username=username, password=password)\nKeyError: 'password'
panic: runtime error: index out of range [3] with length 3\n\ngoroutine 1 [running]:\nmain.main()\n\t/tmp/x/main.go:9 +0x1d
[main 1a2b3c4] Fix token refresh race\n 3 files changed, 42 insertions(+), 7 deletions(-)
commit a94a8fe5ccb19ba61c4c0873d391e987982fbbd3\nAuthor: Bob Smith <bob@example.com>\nDate:   Mon Jan 5 10:11:12 2026 +0100\n\n    Improve password prompts
a94a8fe5ccb19ba61c4c0873d391e987982fbbd3\trefs/heads/main\n9f86d081884c7d659a2feaa0c55ad0153b1c4429\trefs/tags/v1.0.0
diff --git a/src/auth.ts b/src/auth.ts\nindex 83db48f..bf2a9c1 100644\n--- a/src/auth.ts\n+++ b/src/auth.ts\n@@ -10,7 +10,7 @@ export function login(user: string, password: string) {
"node_modules/lodash": {\n  "version": "4.17.21",\n  "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",\n  "integrity": "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg=="
golang.org/x/crypto v0.17.0 h1:r8bRNjWL3GshPW3gkd+RpvzWrZAwPS49OmTGZ/uhM4k=
checksum = "9f86d081884c7d659a2feaa0c55ad015b1c44298fc1c149afbf4c8996fb92427"
CONTAINER ID   IMAGE          COMMAND                  STATUS         PORTS\n3f4e1a2b9c8d   postgres:16    "docker-entrypoint.s…"   Up 3 minutes   0.0.0.0:5432->5432/tcp
NAME                            READY   STATUS    RESTARTS   AGE\nauth-6d4cf56db6-x7k2p           1/1     Running   0          3d2h
root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:*:2:2:bin:/bin:/usr/sbin/nologin
added 1423 packages, and audited 1424 packages in 32s\n\n231 packages are looking for funding\n  run npm fund for details
Successfully installed certifi-2023.11.17 charset-normalizer-3.3.2 idna-3.6 requests-2.31.0 urllib3-2.1.0
Listening on http://127.0.0.1:3000 (pid 48213)
{"id":"3f2504e0-4f89-41d3-9a0c-0305e82c3301","status":"active","createdAt":"2026-01-05T10:11:12.345Z","tokenCount":1523}
2026-01-05 10:11:12.345 INFO  [http-nio-8080-exec-1] c.a.a.AuthController : Login succeeded for user 42 in 13 ms
HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n{"error":"Invalid username or password"}
Error: Cannot find module './tokenizer'\nRequire stack:\n- /app/src/index.js
remote: Resolving deltas: 100% (12/12), completed with 8 local objects.
main.go:12:2: "encoding/hex" imported and not used
Your branch is ahead of 'origin/main' by 2 commits.
useEffect(() => {\n  if (!token) return;\n  fetchUser(token).then(setUser);\n}, [token]);
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {\n\tpassword := r.FormValue("password")\n\tif password == "" {\n\t\thttp.Error(w, "missing password", http.StatusBadRequest)\n\t}\n}
<label htmlFor="password">Password</label>\n<input id="password" type="password" autoComplete="current-password" />
class PasswordResetView(View):\n    template_name = "accounts/password_reset.html"\n    success_url = reverse_lazy("login")
expect(screen.getByLabelText('Password')).toBeInTheDocument();
users.password_hash VARCHAR(255) NOT NULL,\nusers.reset_token VARCHAR(64) DEFAULT NULL,
on: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    env:\n      NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}
.PHONY: test\ntest:\n\tgo test ./... -count=1
exit code 1337, error code 40012, HTTP status code 503
order 4111 shipped 2026 units to zip code 90210
the login page and the settings page use the same token helper
(?i)password\s*[:=]\s*["'][^"']+["']
class\s+\w*Password\w*
func \(.*\) (Encrypt|Decrypt)\(
TODO|FIXME|HACK`

// The same about logins, tokens and passwords, where mistakes are likeliest. \\q is a backquote.
const everydayAuth = `git commit -m "feat(auth): add JWT refresh token rotation (#482)"
git commit -am "Rename PasswordHasher to CredentialHasher; bump lodash to 4.17.21"
git log --author=jagp --since=2.weeks --oneline -- src/auth/login
git log -S'resetPassword' --oneline -- packages/server
git diff HEAD~3 -- src/lib/token-store.ts
git checkout feature/ACME-812-sso-login-kerberos
git push origin --delete bugfix/jwt-expiry-drift
git show HEAD:config/default-credentials.example.yml
git fetch origin pull/231/head:pr-231 && git checkout pr-231
git config --local credential.helper cache
npm run test:unit -- AuthForm.spec.tsx
npm install jsonwebtoken bcryptjs passport passport-jwt
npm uninstall @auth0/nextjs-auth0 && npm i next-auth@beta
npm login --scope=@acme --registry=https://npm.pkg.github.com
npx prisma migrate dev --name add_password_reset_tokens
npx ts-node scripts/createAdminUser.ts --email admin@example.com
npx jest --testNamePattern "rejects expired tokens" --runInBand
npx cypress run --spec cypress/e2e/login.cy.ts --browser chrome
yarn dlx shadcn-ui@latest add input label button
pytest tests/auth/test_password_policy.py::TestPolicy::test_min_length -vv
pytest -k "token and not slow" --maxfail=1 --cov=app.auth
python scripts/rotate_keys.py --dry-run --verbose
python -m black app/security && python -m isort app/security
pip install passlib[bcrypt] python-jose[cryptography] argon2-cffi
poetry add pyjwt@^2.8 && poetry run alembic revision --autogenerate -m "add api_keys table"
go test ./internal/token -run TestParse/expired -v
go run ./cmd/keygen -type ed25519 -out /tmp/dev.key
go doc crypto/bcrypt.CompareHashAndPassword
cargo test auth::password::tests::verify_rejects_wrong -- --exact
cargo add argon2 rand_core --features std
docker exec -it keycloak /opt/keycloak/bin/kcadm.sh get realms
docker compose -f docker-compose.test.yml run --rm api pytest tests/login
docker logs vault-dev --tail 50 2>&1 | grep -i unseal
docker login ghcr.io
docker login -u acmebot --password-stdin < ~/.docker/ghcr_token
kubectl create secret generic app-config --from-file=config.yaml
kubectl create secret tls web-tls --cert=tls.crt --key=tls.key
kubectl get secrets -A | grep -i vault
kubectl create token deployer --duration=1h > /dev/null
kubectl exec deploy/api -- printenv NODE_ENV
helm get values keycloak -n identity > values.keycloak.yaml
helm upgrade vault hashicorp/vault -n vault -f vault-values.yaml --version 0.27.0
terraform import aws_secretsmanager_secret.db prod/db/credentials
terraform state rm module.auth.aws_iam_access_key.deployer
aws iam list-access-keys --user-name deploy-bot
aws cognito-idp list-users --user-pool-id us-east-1_Ab12Cd34E
aws secretsmanager get-secret-value --secret-id prod/db --query SecretString > /dev/null
aws ssm get-parameters-by-path --path /app/prod --recursive
az keyvault secret list --vault-name acme-kv -o table
gcloud secrets versions list db-password
gcloud auth application-default login
gh secret list --repo acme/api
gh auth status
gh auth refresh -h github.com -s read:packages
vault policy write app-read policies/app-read.hcl
vault token lookup -format=json | jq .data.policies
vault kv list secret/app
openssl rand -hex 32 > /dev/null
openssl genrsa -out jwt.key 2048 && openssl rsa -in jwt.key -pubout -out jwt.pub
openssl s_client -connect example.com:443 -servername example.com </dev/null
ssh-copy-id -i ~/.ssh/deploy.pub deploy@staging.example.com
ssh -L 5433:localhost:5432 bastion.example.com -N -f
ssh deploy@staging "cd /srv/app && docker compose pull && docker compose up -d"
grep -rn "Authorization" src/middleware --include='*.ts' -l
grep -E "password|secret" .env.example | cut -d= -f1
grep -rn 'validateToken(' app/ | wc -l
rg "Bearer \$\{" -g '!node_modules' src
rg -i "forgot.?password" apps/web/app
sed -i "s/SESSION_TIMEOUT=30/SESSION_TIMEOUT=60/" .env.example
sed -i 's/passwordMinLength: 8/passwordMinLength: 12/' src/config/policy.ts
awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/' chain.pem > leaf.pem
curl -i -X OPTIONS http://localhost:4000/auth/login -H 'Origin: http://localhost:3000'
curl -s http://localhost:4000/.well-known/openid-configuration | jq .token_endpoint
curl -s -H "Authorization: Bearer $(cat /tmp/token)" localhost:4000/me | jq
curl -sS "http://localhost:9200/_cat/indices?v&s=index"
psql "$DATABASE_URL" -c "ALTER TABLE users ADD COLUMN password_changed_at timestamptz"
psql -d app -c "SELECT count(*) FROM sessions WHERE expires_at < now()"
psql -U postgres -c "CREATE ROLE readonly NOLOGIN"
mysql -u root -p app < db/migrations/004_add_tokens.sql
redis-cli --scan --pattern 'refresh_token:*' | head
python -c "import secrets; print(len(secrets.token_hex(16)))" > /dev/null
echo "Checking login flow..." && ./scripts/smoke-login.sh http://localhost:3000
echo 'Password reset complete' >> CHANGELOG.md
export VAULT_ADDR=https://vault.example.com:8200 VAULT_NAMESPACE=admin
export AWS_PROFILE=staging AWS_REGION=eu-central-1
AUTH_DISABLED=true SESSION_STORE=memory npm run dev
SECRET_KEY_FILE=/run/secrets/key gunicorn app:app
chmod 600 ~/.ssh/id_rsa ~/.netrc && ls -la ~/.ssh
find . -name '*credentials*' -not -path './node_modules/*'
tar czf auth-service-1.4.2.tgz -C services/auth .
systemctl restart sssd && sssctl user-checks jdoe
mkdir -p apps/web/app/\(auth\)/forgot-password && touch apps/web/app/\(auth\)/forgot-password/page.tsx
mv src/components/LoginForm.jsx src/components/LoginForm.tsx
code --install-extension GitHub.vscode-pull-request-github
Fix flaky login test by waiting for the token refresh
Add unit tests for password strength validator
Find usages of verifyPassword across the monorepo
Check which env vars the auth module reads
Move the session secret to an environment variable
Show how the API key middleware handles missing headers
Look up OAuth callback route and its state parameter
Implement passwordless login with magic links
Rename the credential store interface and update callers
Run Keycloak locally and import the test realm
Debug why Kerberos auth fails with KRB_AP_ERR_SKEW
Password field should have a show/hide toggle
Make password hashing use Argon2id with sane parameters
Token bucket rate limiter for the login endpoint
Please review the authentication flow in apps/web and write a summary. The login page posts to /api/login and the token is kept in an httpOnly cookie. Do not change the password policy.
You are investigating a bug: users with a plus sign in their email cannot reset their password. Start at services/auth/src/reset.ts, look at how the token is encoded, and report back with file names and line numbers.
Search the repo for places that log request headers, since Authorization or Cookie headers might end up in Datadog.
✓ AuthForm › disables the submit button while signing in (38 ms)\n✕ AuthForm › shows "Invalid credentials" on 401 (102 ms)\n\nExpected substring: "Invalid credentials"\nReceived string: "Something went wrong"
FAILED tests/auth/test_token.py::test_expired_token - assert 200 == 401\n1 failed, 27 passed, 1 warning in 3.12s
src/auth/password.ts:12:export function hashPassword(password: string): Promise<string> {\nsrc/auth/password.ts:18:export function verifyPassword(password: string, hash: string) {\nsrc/routes/login.ts:7:import { verifyPassword } from '../auth/password'
WARNING: Your password will expire in 7 days.\nPlease change it with passwd(1).
Login Succeeded\nWARNING! Your password will be stored unencrypted in /root/.docker/config.json.
NAME              TYPE                                  DATA   AGE\ndb-credentials    Opaque                                2      41d\nregcred           kubernetes.io/dockerconfigjson        1      41d
[14:02:11] INFO auth.service - user 1842 logged in from 10.2.3.4\n[14:02:12] WARN auth.service - token refresh failed for session s_1842: expired
github.com\n  ✓ Logged in to github.com account jagp (keyring)\n  - Active account: true\n  - Git operations protocol: https\n  - Token scopes: 'gist', 'read:org', 'repo'
export interface LoginRequest {\n  username: string;\n  password: string;\n  rememberMe?: boolean;\n}
const { data: session } = useSession();\nif (!session?.user) redirect('/login');
type Credentials struct {\n\tUsername string \qyaml:"username"\q\n\tPassword string \qyaml:"password"\q\n}
def verify_password(plain: str, hashed: str) -> bool:\n    return pwd_context.verify(plain, hashed)\n\n\nclass TokenPayload(BaseModel):\n    sub: str | None = None
{"name": "auth-service", "version": "2.3.1", "scripts": {"test": "jest", "keys:generate": "node scripts/keys.js"}, "dependencies": {"jose": "^5.2.0", "passport": "^0.7.0"}}
openapi: 3.0.3\npaths:\n  /login:\n    post:\n      requestBody:\n        content:\n          application/json:\n            schema:\n              properties:\n                username: {type: string}\n                password: {type: string, format: password, minLength: 12}
password:\n  minLength: 12\n  requireDigit: true\n  history: 5\ntoken:\n  ttl: 15m\n  issuer: https://auth.example.com
<p>Forgot your password? <a href="/reset">Reset it here</a></p>\n<button type="submit">Sign in</button>
| Column | Type | Notes |\n|---|---|---|\n| password_hash | text | argon2id |\n| api_token | uuid | nullable |
"auth.login.title": "Sign in to your account",\n"auth.login.password": "Password",\n"auth.login.forgot": "Forgot your password?",\n"auth.reset.password_label": "New password"
error[E0308]: mismatched types\n  --> src/auth.rs:42:31\n   |\n42 |     verify_password(&password, hash)\n   |                               ^^^^ expected \q&str\q, found \qString\q
AssertionError: Expected status code to be 401 but was 200\n    at Object.<anonymous> (/app/test/login.test.js:27:31)
Successfully authenticated user bob@example.com via SAML (idp: okta-prod)`

func TestEveryday(t *testing.T) {
	n := 0
	for _, l := range strings.Split(everyday+"\n"+everydayAuth, "\n") {
		l = strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\r`, "\r", `\q`, "`").Replace(l)
		n++
		if got := newR().Text(l); got != l {
			t.Errorf("changed %q\n     to %q", l, got)
		}
		for _, k := range []string{"command", "stdout", "description", "pattern", "content"} {
			if k == "pattern" && (len(l) > 60 || strings.Contains(l, " -")) {
				continue
			}
			if got := newR().Value(map[string]any{k: l}).(map[string]any)[k]; got != l {
				t.Errorf("%s: changed %q\n     to %q", k, l, got)
			}
		}
	}
	if n < 300 {
		t.Errorf("only %d lines", n)
	}
}
