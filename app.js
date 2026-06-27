// fake-oauth-server.js

const express = require("express");
const crypto = require("crypto");

const app = express();
const PORT = 3000;

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

const codes = new Map();
const tokens = new Map();

const clients = {
	"my-client": {
		client_secret: "super-secret"
	}
};

//
// Authorization Endpoint
//
app.get("/authorize", (req, res) => {
	const {
		response_type,
		client_id,
		redirect_uri,
		state,
		scope
	} = req.query;

	console.log("Authorize request");
	// console.log(req.query);

	if (response_type !== "code") {
		return res.status(400).send("Unsupported response_type");
	}

	const code = crypto.randomBytes(16).toString("hex");

	codes.set(code, {
		client_id,
		redirect_uri,
		scope
	});

	const redirect = new URL(redirect_uri);
	redirect.searchParams.set("code", code);

	if (state) {
		redirect.searchParams.set("state", state);
	}

	console.log(`Redirecting to ${redirect}`);

	res.redirect(redirect.toString());
});

//
// Token Endpoint
//
app.post("/token", (req, res) => {
	const {
		grant_type,
		code,
		client_id,
		client_secret
	} = req.body;

	console.log("Token request:");
	console.log(req.body);

	if (grant_type !== "authorization_code") {
		return res.status(400).json({
			error: "unsupported_grant_type"
		});
	}

	if (!codes.has(code)) {
		return res.status(400).json({
			error: "invalid_grant"
		});
	}

	const client = clients[client_id];

	console.log('client', client_id, client_secret);


	if (!client || client.client_secret !== client_secret) {
		return res.status(401).json({
			error: "invalid_client"
		});
	}

	const access_token = crypto.randomBytes(32).toString("hex");
	const refresh_token = crypto.randomBytes(32).toString("hex");

	tokens.set(access_token, {
		client_id,
		client_secret,
		created: new Date()
	});

	codes.delete(code);

	res.json({
		token_type: "Bearer",
		expires_in: 3600,
		access_token,
		refresh_token,
		scope: "openid profile email"
	});
});

//
// UserInfo Endpoint
//
app.get("/userinfo", (req, res) => {
	const auth = req.headers.authorization || "";

	const token = auth.replace(/^Bearer\s+/i, "");

	if (!tokens.has(token)) {
		return res.status(401).json({
			error: "invalid_token"
		});
	}

	res.json({
		sub: "1234567890",
		name: "Test User",
		given_name: "Test",
		family_name: "User",
		email: "test@example.com",
		preferred_username: "test.user"
	});
});

app.listen(PORT, () => {
	console.log(`Fake OAuth server running on http://localhost:${PORT}`);
});