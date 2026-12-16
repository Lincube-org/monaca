//! The China-ecosystem social providers — Batch P (R2-03).
//!
//! Each of these is OAuth-shaped but differs from the generic mapping in three places: the
//! authorization parameter that carries the client id (`appid`, `app_id` or `client_id`), the
//! token request (query string, JSON body, or a two-step corp token), and the userinfo
//! document. None of them speaks OIDC and none supports PKCE, so they are mapped here rather
//! than through [`crate::social`]'s generic shape.
//!
//! WeChat (both the QR and the official-account flow) asserts no address at all. Its identity
//! is the provider account: the caller receives `synthetic_email`, a reserved `.invalid`
//! placeholder derived from the provider identity, and `resolve_sign_in_account` keys the
//! account on that identity rather than on a deliverable address. Feishu, WeCom and DingTalk
//! do assert one, and it is treated like any other provider-verified address.

use monaca_store::SocialConnectorRow;
use reqwest::Url;
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::social::{SocialUser, provider_error};
use crate::state::AppState;

async fn guarded_client(state: &AppState, endpoint: &str) -> Result<reqwest::Client, ApiError> {
    let guarded = crate::outbound::guard(
        endpoint,
        443,
        state.config.allow_private_outbound,
        state.config.production,
    )
    .await
    .map_err(|_| provider_error("the provider endpoint was refused"))?;
    crate::outbound::client(&guarded, std::time::Duration::from_secs(10))
        .map_err(|_| provider_error("the provider HTTP client could not be built"))
}

/// The providers this module owns.
pub(crate) fn owns(provider: &str) -> bool {
    matches!(
        provider,
        "wechat_qr" | "wechat_mp" | "feishu" | "wecom" | "dingtalk"
    )
}

/// Run the provider's token exchange and userinfo read.
///
/// `base` is the dev/CI mock origin when one is configured. It replaces only WeCom's third
/// call, because the mock already serves the generic authorize/token/userinfo aliases.
pub(crate) async fn read_user(
    state: &AppState,
    connector: &SocialConnectorRow,
    secret: &str,
    code: &str,
    redirect_uri: &str,
    base: Option<&str>,
) -> Result<SocialUser, ApiError> {
    match connector.provider.as_str() {
        "wechat_qr" | "wechat_mp" => wechat_user(state, connector, secret, code).await,
        "feishu" => feishu_user(state, connector, secret, code, redirect_uri).await,
        "wecom" => wecom_user(state, connector, secret, code, base).await,
        "dingtalk" => dingtalk_user(state, connector, secret, code).await,
        other => Err(provider_error(&format!(
            "`{other}` is not a China provider"
        ))),
    }
}

/// A JSON document from a provider, or the shared "not usable" error.
async fn read_json(
    response: reqwest::Response,
    connector: &SocialConnectorRow,
    what: &str,
) -> Result<Value, ApiError> {
    response.json().await.map_err(|_| {
        tracing::warn!(connector = %connector.connector_id, "provider {what} is not JSON");
        provider_error("the provider returned a document this server cannot read")
    })
}

/// WeChat's `errcode` is `0` on success and absent on some endpoints.
fn wechat_ok(document: &Value) -> bool {
    match document.get("errcode") {
        None => true,
        Some(value) => value.as_i64() == Some(0),
    }
}

/// WeChat Open Platform (`wechat_qr`) and the official account (`wechat_mp`).
///
/// Both share `sns/oauth2/access_token` and `sns/userinfo`; they differ only in the authorize
/// endpoint and the scope, which the preset already carries. The identity is `unionid` when
/// the provider returns one — it is stable across an account's apps — and `openid` otherwise.
async fn wechat_user(
    state: &AppState,
    connector: &SocialConnectorRow,
    secret: &str,
    code: &str,
) -> Result<SocialUser, ApiError> {
    let token_client = guarded_client(state, &connector.token_url).await?;
    let token_url = Url::parse(&connector.token_url)
        .map_err(|_| provider_error("the connector's token URL is malformed"))?;
    let response = token_client
        .get(token_url)
        .query(&[
            ("appid", connector.client_id.as_str()),
            ("secret", secret),
            ("code", code),
            ("grant_type", "authorization_code"),
        ])
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| {
            tracing::warn!(connector = %connector.connector_id, "WeChat token endpoint unreachable");
            provider_error("the provider's token endpoint could not be reached")
        })?;
    if !response.status().is_success() {
        tracing::warn!(
            status = %response.status(),
            connector = %connector.connector_id,
            "WeChat token exchange refused"
        );
        return Err(provider_error("the provider rejected the code exchange"));
    }
    let token_document = read_json(response, connector, "token response").await?;
    if !wechat_ok(&token_document) {
        let errcode = token_document
            .get("errcode")
            .and_then(|value| value.as_i64())
            .unwrap_or(-1);
        tracing::warn!(
            connector = %connector.connector_id,
            errcode,
            "WeChat refused the code exchange"
        );
        return Err(provider_error("the provider rejected the code exchange"));
    }
    let Some(access_token) = token_document
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    else {
        return Err(provider_error("the provider returned no access token"));
    };
    let Some(openid) = token_document
        .get("openid")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    else {
        return Err(provider_error("the provider returned no openid"));
    };
    let token_unionid = token_document
        .get("unionid")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let openid = openid.to_owned();

    let userinfo_client = guarded_client(state, &connector.userinfo_url).await?;
    let userinfo_url = Url::parse(&connector.userinfo_url)
        .map_err(|_| provider_error("the connector's userinfo URL is malformed"))?;
    let response = userinfo_client
        .get(userinfo_url)
        .query(&[("access_token", access_token), ("openid", openid.as_str())])
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| {
            tracing::warn!(connector = %connector.connector_id, "WeChat userinfo unreachable");
            provider_error("the provider's userinfo endpoint could not be reached")
        })?;
    if !response.status().is_success() {
        return Err(provider_error("the provider refused the userinfo request"));
    }
    let user_document = read_json(response, connector, "userinfo").await?;
    if !wechat_ok(&user_document) {
        return Err(provider_error("the provider refused the userinfo request"));
    }

    let subject = user_document
        .get("unionid")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or(token_unionid)
        .unwrap_or(openid);
    let name = user_document
        .get("nickname")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    Ok(SocialUser {
        synthetic_email: Some(synthetic_email(&connector.provider, &subject)),
        subject,
        email: None,
        email_verified: false,
        name,
    })
}

/// Feishu (Lark) — an OAuth 2.0 user token, then `authen/v1/user_info`.
///
/// The tenant asserts the address, so it is taken as verified. `enterprise_email` is the
/// fallback because a personal account carries only that one.
async fn feishu_user(
    state: &AppState,
    connector: &SocialConnectorRow,
    secret: &str,
    code: &str,
    redirect_uri: &str,
) -> Result<SocialUser, ApiError> {
    let token_client = guarded_client(state, &connector.token_url).await?;
    let response = token_client
        .post(&connector.token_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .json(&json!({
            "grant_type": "authorization_code",
            "client_id": connector.client_id,
            "client_secret": secret,
            "code": code,
            "redirect_uri": redirect_uri,
        }))
        .send()
        .await
        .map_err(|err| {
            tracing::warn!(
                error = %err.without_url(),
                connector = %connector.connector_id,
                "Feishu token endpoint unreachable"
            );
            provider_error("the provider's token endpoint could not be reached")
        })?;
    if !response.status().is_success() {
        tracing::warn!(
            status = %response.status(),
            connector = %connector.connector_id,
            "Feishu token exchange refused"
        );
        return Err(provider_error("the provider rejected the code exchange"));
    }
    let token_document = read_json(response, connector, "token response").await?;
    if let Some(code) = token_document.get("code").and_then(Value::as_i64)
        && code != 0
    {
        tracing::warn!(
            connector = %connector.connector_id,
            code,
            "Feishu refused the code exchange"
        );
        return Err(provider_error("the provider rejected the code exchange"));
    }
    // v2 answers flat; the older v1 shape nests everything under `data`.
    let token_payload = token_document.get("data").unwrap_or(&token_document);
    let Some(access_token) = token_payload
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    else {
        return Err(provider_error("the provider returned no access token"));
    };
    let access_token = access_token.to_owned();

    let userinfo_client = guarded_client(state, &connector.userinfo_url).await?;
    let response = userinfo_client
        .get(&connector.userinfo_url)
        .bearer_auth(&access_token)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|err| {
            tracing::warn!(
                error = %err.without_url(),
                connector = %connector.connector_id,
                "Feishu userinfo unreachable"
            );
            provider_error("the provider's userinfo endpoint could not be reached")
        })?;
    if !response.status().is_success() {
        return Err(provider_error("the provider refused the userinfo request"));
    }
    let user_document = read_json(response, connector, "userinfo").await?;
    if let Some(code) = user_document.get("code").and_then(Value::as_i64)
        && code != 0
    {
        return Err(provider_error("the provider refused the userinfo request"));
    }
    let user_payload = user_document.get("data").unwrap_or(&user_document);

    let subject = user_payload
        .get("union_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            user_payload
                .get("open_id")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
        })
        .ok_or_else(|| provider_error("the provider returned no subject"))?
        .to_owned();
    let email = user_payload
        .get("email")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            user_payload
                .get("enterprise_email")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
        })
        .map(str::to_owned);
    Ok(SocialUser {
        subject,
        email_verified: email.is_some(),
        email,
        name: user_payload
            .get("name")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        synthetic_email: None,
    })
}

/// WeCom (Enterprise WeChat) — a corp token, `auth/getuserinfo` for the employee id, then
/// `auth/getuserdetail` for the address.
///
/// The corp asserts the address, so it is taken as verified. An external contact has no
/// employee id, and is refused rather than mapped onto an unrelated account.
async fn wecom_user(
    state: &AppState,
    connector: &SocialConnectorRow,
    secret: &str,
    code: &str,
    base: Option<&str>,
) -> Result<SocialUser, ApiError> {
    let token_client = guarded_client(state, &connector.token_url).await?;
    let token_url = Url::parse(&connector.token_url)
        .map_err(|_| provider_error("the connector's token URL is malformed"))?;
    let response = token_client
        .get(token_url)
        .query(&[
            ("corpid", connector.client_id.as_str()),
            ("corpsecret", secret),
        ])
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|err| {
            tracing::warn!(
                error = %err.without_url(),
                connector = %connector.connector_id,
                "WeCom token endpoint unreachable"
            );
            provider_error("the provider's token endpoint could not be reached")
        })?;
    if !response.status().is_success() {
        return Err(provider_error("the provider rejected the code exchange"));
    }
    let token_document = read_json(response, connector, "token response").await?;
    if token_document
        .get("errcode")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        != 0
    {
        return Err(provider_error("the provider rejected the code exchange"));
    }
    let Some(access_token) = token_document
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    else {
        return Err(provider_error("the provider returned no access token"));
    };
    let access_token = access_token.to_owned();

    let userinfo_client = guarded_client(state, &connector.userinfo_url).await?;
    let userinfo_url = Url::parse(&connector.userinfo_url)
        .map_err(|_| provider_error("the connector's userinfo URL is malformed"))?;
    let response = userinfo_client
        .get(userinfo_url)
        .query(&[("access_token", access_token.as_str()), ("code", code)])
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|err| {
            tracing::warn!(
                error = %err.without_url(),
                connector = %connector.connector_id,
                "WeCom userinfo unreachable"
            );
            provider_error("the provider's userinfo endpoint could not be reached")
        })?;
    if !response.status().is_success() {
        return Err(provider_error("the provider refused the userinfo request"));
    }
    let user_document = read_json(response, connector, "userinfo").await?;
    if user_document
        .get("errcode")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        != 0
    {
        return Err(provider_error("the provider refused the userinfo request"));
    }
    if user_document.get("OpenId").is_some() || user_document.get("external_userid").is_some() {
        return Err(provider_error(
            "an external contact has no employee identity to sign in with",
        ));
    }
    let Some(userid) = user_document
        .get("UserId")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    else {
        return Err(provider_error("the provider returned no user id"));
    };
    let Some(ticket) = user_document
        .get("user_ticket")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    else {
        return Err(provider_error("the provider returned no user ticket"));
    };
    let userid = userid.to_owned();
    let ticket = ticket.to_owned();

    let detail_url = match base {
        Some(base) => format!("{}/cgi-bin/auth/getuserdetail", base.trim_end_matches('/')),
        None => "https://qyapi.weixin.qq.com/cgi-bin/auth/getuserdetail".to_owned(),
    };
    let detail_client = guarded_client(state, &detail_url).await?;
    let response = detail_client
        .post(detail_url)
        .query(&[("access_token", access_token.as_str())])
        .header(reqwest::header::ACCEPT, "application/json")
        .json(&json!({ "user_ticket": ticket }))
        .send()
        .await
        .map_err(|err| {
            tracing::warn!(
                error = %err.without_url(),
                connector = %connector.connector_id,
                "WeCom detail unreachable"
            );
            provider_error("the provider's detail endpoint could not be reached")
        })?;
    if !response.status().is_success() {
        return Err(provider_error("the provider refused the detail request"));
    }
    let detail_document = read_json(response, connector, "detail").await?;
    if detail_document
        .get("errcode")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        != 0
    {
        return Err(provider_error("the provider refused the detail request"));
    }

    let email = detail_document
        .get("email")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    Ok(SocialUser {
        subject: userid,
        email_verified: email.is_some(),
        email,
        name: detail_document
            .get("name")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        synthetic_email: None,
    })
}

/// DingTalk — the v1.0 user-access-token endpoint, then `contact/users/me`.
///
/// The access token travels in `x-acs-dingtalk-access-token`, not in `Authorization`.
async fn dingtalk_user(
    state: &AppState,
    connector: &SocialConnectorRow,
    secret: &str,
    code: &str,
) -> Result<SocialUser, ApiError> {
    let token_client = guarded_client(state, &connector.token_url).await?;
    let response = token_client
        .post(&connector.token_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .json(&json!({
            "clientId": connector.client_id,
            "clientSecret": secret,
            "code": code,
            "grantType": "authorization_code",
        }))
        .send()
        .await
        .map_err(|err| {
            tracing::warn!(
                error = %err.without_url(),
                connector = %connector.connector_id,
                "DingTalk token endpoint unreachable"
            );
            provider_error("the provider's token endpoint could not be reached")
        })?;
    if !response.status().is_success() {
        tracing::warn!(
            status = %response.status(),
            connector = %connector.connector_id,
            "DingTalk token exchange refused"
        );
        return Err(provider_error("the provider rejected the code exchange"));
    }
    let token_document = read_json(response, connector, "token response").await?;
    let access_token = token_document
        .get("accessToken")
        .and_then(Value::as_str)
        .or_else(|| token_document.get("access_token").and_then(Value::as_str))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| provider_error("the provider returned no access token"))?
        .to_owned();

    let userinfo_client = guarded_client(state, &connector.userinfo_url).await?;
    let response = userinfo_client
        .get(&connector.userinfo_url)
        .header("x-acs-dingtalk-access-token", &access_token)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|err| {
            tracing::warn!(
                error = %err.without_url(),
                connector = %connector.connector_id,
                "DingTalk userinfo unreachable"
            );
            provider_error("the provider's userinfo endpoint could not be reached")
        })?;
    if !response.status().is_success() {
        return Err(provider_error("the provider refused the userinfo request"));
    }
    let user_document = read_json(response, connector, "userinfo").await?;

    let subject = user_document
        .get("unionId")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            user_document
                .get("openId")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
        })
        .ok_or_else(|| provider_error("the provider returned no subject"))?
        .to_owned();
    let email = user_document
        .get("email")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    Ok(SocialUser {
        subject,
        email_verified: email.is_some(),
        email,
        name: user_document
            .get("nick")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .or_else(|| {
                user_document
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
            })
            .map(str::to_owned),
        synthetic_email: None,
    })
}

/// The reserved placeholder address an identity-only provider gets.
///
/// `.invalid` is reserved by RFC 2606 and can never be registered or delivered to, so no real
/// mailbox can collide with one. Only the characters an address may carry are kept, which
/// keeps the value a valid address for the account row.
pub(crate) fn synthetic_email(provider: &str, subject: &str) -> String {
    let mut local = String::with_capacity(subject.len());
    for ch in subject.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            local.push(ch.to_ascii_lowercase());
        } else {
            local.push('-');
        }
    }
    if local.is_empty() {
        local.push_str("unknown");
    }
    format!("{local}@{provider}.invalid")
}
