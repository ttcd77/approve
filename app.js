"use strict";

const origin = "https://ttcd77.github.io";

// SIX ISO 4217 List One, 2026-09-17. Codes without a numeric minor unit are omitted.
const minorUnitExponents = new Map([
  [0, "BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF"],
  [2, "AED AFN ALL AMD AOA ARS AUD AWG AZN BAM BBD BDT BMD BND BOB BOV BRL " +
    "BSD BTN BWP BYN BZD CAD CDF CHE CHF CHW CNY COP COU CRC CUP CVE CZK " +
    "DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GTQ GYD HKD " +
    "HNL HTG HUF IDR ILS INR IRR JMD KES KGS KHR KPW KYD KZT LAK LBP LKR " +
    "LRD LSL MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN " +
    "NAD NGN NIO NOK NPR NZD PAB PEN PGK PHP PKR PLN QAR RON RSD RUB SAR " +
    "SBD SCR SDG SEK SGD SHP SLE SOS SRD SSP STN SVC SYP SZL THB TJS TMT " +
    "TOP TRY TTD TWD TZS UAH USD USN UYU UZS VED VES WST XAD XCD XCG YER " +
    "ZAR ZMW ZWG"],
  [3, "BHD IQD JOD KWD LYD OMR TND"],
  [4, "CLF UYW"],
].flatMap(([exponent, codes]) => codes.split(" ").map((code) => [code, exponent])));

const fields = document.querySelector("#fields");
const button = document.querySelector("#sign");
const status = document.querySelector("#status");
const output = document.querySelector("#assertion");

function encode(bytes) {
  return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function decode(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Invalid base64url");
  const bytes = Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
  if (encode(bytes) !== value) throw new Error("Noncanonical base64url");
  return bytes;
}

function renderHeadline(request) {
  const headline = document.querySelector("#headline");
  if (request.action === "money") {
    const exponent = minorUnitExponents.get(request.currency);
    if (exponent === undefined) throw new Error("Unsupported currency");
    // Split the exact integer's digits to avoid floating-point rounding in the display.
    const digits = String(request.amount_minor).padStart(exponent + 1, "0");
    const amount = exponent ? digits.slice(0, -exponent) + "." + digits.slice(-exponent) : digits;
    headline.textContent = `PAY ${amount} ${request.currency} to ${request.payee}, ${request.recurrence}`;
  } else if (request.action === "delete") {
    headline.textContent = `DELETE ${request.target_count} targets, reversible: ${request.reversible ? "yes" : "no"}`;
  } else {
    const verbs = {
      grant: "GRANT access to",
      key_new: "CREATE a key or token for",
      security_setting: "CHANGE security settings for",
      elevation: "ELEVATE agent",
    };
    const scope = document.createElement("bdi");
    scope.textContent = request.scope;
    headline.append(`${verbs[request.action]} ${request.target}, scope: `, scope,
      `, expires: ${request.grant_expiry}`);
  }
  headline.style.whiteSpace = "pre-wrap";
  headline.style.overflowWrap = "anywhere";
  headline.hidden = false;
}

function toHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function encodeAssertion(credential) {
  const response = credential.response;
  return encode(new TextEncoder().encode(JSON.stringify({
    id: encode(new Uint8Array(credential.rawId)),
    authenticatorData: encode(new Uint8Array(response.authenticatorData)),
    clientDataJSON: encode(new Uint8Array(response.clientDataJSON)),
    signature: encode(new Uint8Array(response.signature)),
  })));
}

function enrol(rpId) {
  document.querySelector("#review").hidden = true;
  document.querySelector("#enrol").hidden = false;
  const create = document.querySelector("#create");
  const test = document.querySelector("#test");
  if (typeof window.AuthenticatorAttestationResponse?.prototype.getAuthenticatorData !== "function") {
    status.textContent = "This browser cannot enrol a passkey here. Use an updated browser.";
    return;
  }
  create.disabled = false;
  create.addEventListener("click", async () => {
    create.disabled = true;
    try {
      const credential = await navigator.credentials.create({publicKey: {
        rp: {id: rpId, name: "Approval signer"},
        user: {id: crypto.getRandomValues(new Uint8Array(32)), name: "approver", displayName: "Approval signer"},
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [{type: "public-key", alg: -7}],
        authenticatorSelection: {residentKey: "required", userVerification: "required"},
        attestation: "none",
      }});

      // Registration authenticator data ends with the original COSE key when ED is clear.
      // The attested credential ID starts at byte 55, after its two-byte length.
      const bytes = new Uint8Array(credential.response.getAuthenticatorData());
      const id = new Uint8Array(credential.rawId);
      const keyStart = 55 + id.length;
      if (bytes.length <= keyStart || (bytes[32] & 0xc5) !== 0x45 ||
          new DataView(bytes.buffer).getUint16(53) !== id.length ||
          encode(bytes.subarray(55, keyStart)) !== encode(id)) {
        throw new Error("Unexpected registration authenticator data");
      }
      const key = bytes.subarray(keyStart);
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", key));
      document.querySelector("#credential-id").value = encode(id);
      document.querySelector("#cose-key").value = encode(key);
      document.querySelector("#fingerprint").textContent = toHex(digest).slice(0, 16);
      status.textContent = "Passkey created. Get a test assertion to finish checking it.";
      test.disabled = false;
      test.addEventListener("click", async () => {
        test.disabled = true;
        const proof = document.querySelector("#test-assertion");
        proof.value = "";
        try {
          // A separate challenge domain prevents using this proof as an approval.
          const label = new TextEncoder().encode("approve enrolment proof v1: " + toHex(digest));
          const challenge = await crypto.subtle.digest("SHA-256", label);
          const assertion = await navigator.credentials.get({publicKey: {
            rpId, challenge, userVerification: "required", allowCredentials: [{type: "public-key", id}],
          }});
          proof.value = encodeAssertion(assertion);
          status.textContent = "Test assertion ready to copy.";
        } catch {
          status.textContent = "Test assertion failed. Try again with the same passkey.";
        } finally {
          test.disabled = false;
        }
      });
    } catch {
      status.textContent = "Enrolment did not finish. Check your passkeys before trying again.";
      create.disabled = false;
    }
  });
}

async function load() {
  if (window.self !== window.top) throw new Error("Open the signer directly");
  if (location.origin !== origin) throw new Error("Unexpected signer origin");
  const rpId = new URL(origin).hostname;
  const fragment = location.hash.slice(1);
  if (fragment === "enrol") {
    enrol(rpId);
    return;
  }
  if (fragment.length > 87382) throw new Error("Request too large");
  const bytes = decode(fragment);
  const source = new TextDecoder("utf-8", {fatal: true, ignoreBOM: true}).decode(bytes);
  const request = JSON.parse(source);
  const base = ("format_version ledger_instance data_line data_class item revision action target scope " +
    "executor grant_expiry sign_by operation_id nonce created_utc requester reason core_hash " +
    "rule_version key_fingerprint row_hash").split(" ");
  const extra = new Map([
    ["grant", []], ["key_new", []], ["security_setting", []], ["elevation", []],
    ["money", ["payee", "amount_minor", "currency", "recurrence"]],
    ["delete", ["target_list_sha256", "target_count", "reversible"]],
  ]);
  if (!request || request.format_version !== 1 || !extra.has(request.action)) {
    throw new Error("Unknown request format or action");
  }
  const keys = [...base, ...extra.get(request.action)].sort();
  if (Object.keys(request).length !== keys.length || keys.some((key) => !Object.hasOwn(request, key)) ||
      JSON.stringify(request, keys) !== source) {
    throw new Error("Invalid fields or noncanonical request");
  }
  const integers = new Set(["format_version", "item", "revision", "amount_minor", "target_count"]);
  const hashes = new Set(["core_hash", "key_fingerprint", "target_list_sha256", "row_hash"]);
  for (const key of keys) {
    const value = request[key];
    let valid;
    if (integers.has(key)) {
      valid = Number.isSafeInteger(value) && value >= 1;
    } else if (key === "reversible") {
      valid = typeof value === "boolean";
    } else {
      valid = typeof value === "string" && /[^ ]/.test(value) &&
        !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value) &&
        Array.from(value).every((char) => {
          const point = char.codePointAt(0);
          return !(point >= 0xfdd0 && point <= 0xfdef) && (point & 0xffff) < 0xfffe;
        });
    }
    if (!valid || (typeof value === "string" && key !== "reason" && key !== "scope" &&
        /[^\x20-\x7e]/.test(value)) || (hashes.has(key) && !/^[0-9a-f]{64}$/.test(value))) {
      throw new Error("Invalid request field");
    }
  }
  const times = ["created_utc", "sign_by", "grant_expiry"].map((key) => {
    const value = request[key];
    if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(value) ||
        value.startsWith("0000-")) throw new Error("Invalid UTC timestamp");
    const parsed = new Date(value);
    if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== value.slice(0, -1) + ".000Z") {
      throw new Error("Invalid UTC timestamp");
    }
    return parsed.getTime();
  });
  if (!["P", "C"].includes(request.data_line) || decode(request.nonce).length < 16 ||
      (request.currency !== undefined && !/^[A-Z]{3}$/.test(request.currency)) ||
      !(times[0] < times[1] && times[1] <= times[2])) throw new Error("Invalid request");

  renderHeadline(request);
  for (const key of keys) {
    const label = document.createElement("dt");
    label.textContent = key === "reason" ? "reason (requester's claim)" : key;
    const value = document.createElement("dd");
    value.dir = "ltr";
    value.style.whiteSpace = "pre-wrap";
    value.style.overflowWrap = "anywhere";
    value.textContent = JSON.stringify(request[key]);
    fields.append(label, value);
  }
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  document.querySelector("#digest").textContent = toHex(digest);
  button.disabled = false;
  button.addEventListener("click", async () => {
    button.disabled = true;
    output.value = "";
    try {
      if (location.hash.slice(1) !== fragment) throw new Error("Request changed");
      const credential = await navigator.credentials.get({publicKey: {
        rpId, challenge: digest, userVerification: "required",
      }});
      output.value = encodeAssertion(credential);
      status.textContent = "Assertion ready to copy.";
    } catch {
      status.textContent = "Approval was not signed.";
    } finally {
      button.disabled = false;
    }
  });
}

window.addEventListener("hashchange", () => location.reload());
load().catch(() => { status.textContent = "Unable to load a valid approval request."; });
