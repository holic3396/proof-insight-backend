import { ethers } from "ethers";

// --- Helper Functions ---

function normalizeHex32(h) {
	if (!h) return null;
	const v = h.startsWith("0x") ? h : `0x${h}`;
	if (!/^0x[0-9a-fA-F]{64}$/.test(v)) return null;
	return v;
}

// expected message format that client signs
// we choose a deterministic message so server & client agree
function buildSignedMessage(fileHashHex) {
	// Use a simple domain prefix to avoid accidental replay across other services
	return `Proof Insight: register file hash ${fileHashHex}`;
}

/**
 * Verifies the Cloudflare Turnstile token.
 * @param {string} token The Turnstile token from the client.
 * @param {string} secretKey The Turnstile secret key.
 * @param {string} remoteIp The client's IP address.
 * @returns {Promise<boolean>} Whether the token is valid.
 */
async function verifyTurnstile(token, secretKey, remoteIp) {
	const formData = new FormData();
	formData.append("secret", secretKey);
	formData.append("response", token);
	formData.append("remoteip", remoteIp);

	const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
		method: "POST",
		body: formData,
	});

	const data = await response.json();
	return data.success;
}

// --- Main Logic ---

export default {
	async fetch(request, env) {
		// Dynamically handle CORS based on the request origin and environment variables.
		const allowedOrigins = (env.ALLOWED_ORIGINS || "").split(',').map(o => o.trim());
		const origin = request.headers.get("Origin");
		const corsHeaders = {};

		if (origin && allowedOrigins.includes(origin)) {
			corsHeaders["Access-Control-Allow-Origin"] = origin;
			corsHeaders["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS";
			corsHeaders["Access-Control-Allow-Headers"] = "Content-Type";
		}

		// Handle CORS preflight requests.
		if (request.method === "OPTIONS") {
			return new Response(null, {
				status: 204,
				headers: corsHeaders,
			});
		}

		// The rest of the logic will be wrapped to attach CORS headers to the final response.
		let response;

		// --- Handle GET requests for verification ---
		if (request.method === "GET") {
			try {
				const url = new URL(request.url);
				const fileHash = url.searchParams.get("hash");

				const fileHashHex = normalizeHex32(fileHash);
				if (!fileHashHex) {
					return new Response(
						JSON.stringify({ error: "Invalid or missing 'hash' query parameter. Expect 32-byte hex string." }),
						{ status: 400, headers: { "Content-Type": "application/json" } }
					);
				}

				const provider = new ethers.JsonRpcProvider(env.RPC_URL);
				const contractAbi = ["function getRecord(bytes32 fileHash) external view returns (address, uint256)"];
				const contract = new ethers.Contract(env.CONTRACT_ADDRESS, contractAbi, provider);

				const record = await contract.getRecord(fileHashHex);
				const [owner, timestamp] = record;

				if (Number(timestamp) === 0) {
					response = new Response(JSON.stringify({ found: false }), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				} else {
					response = new Response(JSON.stringify({
						found: true,
						owner,
						timestamp: Number(timestamp),
					}), { status: 200, headers: { "Content-Type": "application/json" } });
				}

			} catch (err) {
				console.error("Verification error:", err);
				response = new Response(JSON.stringify({ error: "An internal server error occurred during verification." }), { status: 500, headers: { "Content-Type": "application/json" } });
			}
		}

		// --- Handle POST requests for registration ---
		else if (request.method === "POST") {
			try {
				const body = await request.json().catch(() => ({}));
				const { fileHash, signature, user, turnstileToken } = body;

				// --- 1. Turnstile CAPTCHA Verification ---
				if (!turnstileToken) {
					response = new Response(JSON.stringify({ error: "Missing Turnstile token." }), {
						status: 400,
						headers: { "Content-Type": "application/json" },
					});
				} else {
					const clientIp = request.headers.get("CF-Connecting-IP");
					const isHuman = await verifyTurnstile(turnstileToken, env.TURNSTILE_SECRET_KEY, clientIp);
					if (!isHuman) {
						response = new Response(JSON.stringify({ error: "CAPTCHA verification failed." }), {
							status: 403,
							headers: { "Content-Type": "application/json" },
						});
					}
				}

				// --- 2. Input Validation ---
				if (!response && (!fileHash || !signature)) {
					response = new Response(
						JSON.stringify({ error: "Missing required fields. Provide 'fileHash' and 'signature'." }),
						{ status: 400, headers: { "Content-Type": "application/json" } }
					);
				}

				const fileHashHex = normalizeHex32(fileHash);
				if (!response && !fileHashHex) {
					response = new Response(
						JSON.stringify({ error: "Invalid fileHash format. Expect 32-byte hex string (0x... 64 hex chars)." }),
						{ status: 400, headers: { "Content-Type": "application/json" } }
					);
				}

				if (!response) {
					// --- 3. Signature Verification ---
					const message = buildSignedMessage(fileHashHex);
					let recoveredAddress;
					try {
						recoveredAddress = ethers.verifyMessage(message, signature);
					} catch (e) {
						response = new Response(JSON.stringify({ error: "Invalid signature or message mismatch." }), {
							status: 400,
							headers: { "Content-Type": "application/json" },
						});
					}

					if (!response && user && ethers.getAddress(user) !== recoveredAddress) {
						response = new Response(
							JSON.stringify({ error: "Provided user address does not match signature." }),
							{ status: 400, headers: { "Content-Type": "application/json" } }
						);
					}

					if (!response) {
						// --- 4. Prepare Blockchain Interaction ---
						const provider = new ethers.JsonRpcProvider(env.RPC_URL);
						const wallet = new ethers.Wallet(env.PRIVATE_KEY, provider);

						const contractAbi = [
							"function storeHash(bytes32 fileHash, address user) external",
							"function getRecord(bytes32 fileHash) external view returns (address, uint256)",
							"function usageCount(address user) external view returns (uint8)",
							"function MAX_FREE_USAGE() external view returns (uint8)",
						];
						const contract = new ethers.Contract(env.CONTRACT_ADDRESS, contractAbi, wallet);

						// --- 5. Pre-flight Checks (to save gas) ---
						// Check if the hash already exists
						const record = await contract.getRecord(fileHashHex);
						if (record.timestamp > 0) {
							response = new Response(JSON.stringify({ error: "ProofInsight: already exists" }), {
								status: 409, // Conflict
								headers: { "Content-Type": "application/json" },
							});
						} else {
							// Check if the user has exceeded the free usage quota
							const [currentUsage, maxUsage] = await Promise.all([
								contract.usageCount(recoveredAddress),
								contract.MAX_FREE_USAGE(),
							]);

							if (currentUsage >= maxUsage) {
								response = new Response(JSON.stringify({ error: "ProofInsight: free usage exceeded" }), {
									status: 403, // Forbidden
									headers: { "Content-Type": "application/json" },
								});
							}
						}

						if (!response) {
							// --- 6. Send Transaction ---
							const tx = await contract.storeHash(fileHashHex, recoveredAddress);
							const receipt = await tx.wait();

							response = new Response(
								JSON.stringify({
									success: true,
									txHash: receipt.hash,
									blockNumber: receipt.blockNumber,
									user: recoveredAddress,
								}),
								{ status: 200, headers: { "Content-Type": "application/json" } }
							);
						}
					}
				}
			} catch (err) {
				console.error("Worker error:", err);
				// For contract errors, provide a more specific message if possible
				if (err.code === "CALL_EXCEPTION") {
					response = new Response(JSON.stringify({ error: "Contract execution failed.", reason: err.reason }), {
						status: 400,
						headers: { "Content-Type": "application/json" },
					});
				} else {
					response = new Response(JSON.stringify({ error: "An internal server error occurred." }), {
						status: 500,
						headers: { "Content-Type": "application/json" },
					});
				}
			}
		} else {
			response = new Response(JSON.stringify({ error: "Method not allowed. Use GET for verification or POST for registration." }), {
				status: 405,
				headers: { "Content-Type": "application/json" },
			});
		}

		// Attach CORS headers to the final response.
		// A new Response object is created to make headers mutable.
		const finalHeaders = new Headers(response.headers);
		Object.entries(corsHeaders).forEach(([key, value]) => {
			finalHeaders.set(key, value);
		});

		return new Response(response.body, {
			status: response.status,
			statusText: response.statusText,
			headers: finalHeaders,
		});
	},
};