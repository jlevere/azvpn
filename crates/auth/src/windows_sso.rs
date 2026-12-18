//! Request a gateway access token from the signed-in Windows account via WAM.
use windows::Security::Authentication::Web::Core::{
    WebAuthenticationCoreManager as Broker, WebTokenRequest, WebTokenRequestStatus,
};
use windows::core::HSTRING;

use crate::{AadConfig, Error, Result, SecretString};

pub async fn acquire(config: &AadConfig) -> Result<SecretString> {
    let broker_error = |error: windows::core::Error| {
        Error::TokenAcquisition(format!(
            "Windows account broker returned {}. Sign in to a Windows work account or use --auth interactive or --auth device-code",
            error.code()
        ))
    };

    let provider = Broker::FindAccountProviderWithAuthorityAsync(
        &HSTRING::from("https://login.microsoft.com"),
        &HSTRING::from("organizations"),
    )
    .map_err(broker_error)?
    .await
    .map_err(broker_error)?;
    let request = WebTokenRequest::Create(
        &provider,
        &HSTRING::new(),
        &HSTRING::from(config.client_id()),
    )
    .map_err(broker_error)?;
    let properties = request.Properties().map_err(broker_error)?;
    for (name, value) in [
        ("resource", config.audience.clone()),
        (
            "authority",
            format!("https://login.microsoftonline.com/{}", config.tenant_id),
        ),
    ] {
        properties
            .Insert(&HSTRING::from(name), &HSTRING::from(value))
            .map_err(broker_error)?;
    }
    if config.enable_groups {
        properties
            .Insert(
                &HSTRING::from("claims"),
                &HSTRING::from(crate::GROUPS_CLAIMS_JSON),
            )
            .map_err(broker_error)?;
    }
    let response = Broker::GetTokenSilentlyAsync(&request)
        .map_err(broker_error)?
        .await
        .map_err(broker_error)?;
    let status = response.ResponseStatus().map_err(broker_error)?;
    if status != WebTokenRequestStatus::Success {
        return Err(Error::TokenAcquisition(format!(
            "Windows device SSO did not supply a token ({status:?}); sign in to your work account or use --auth interactive or --auth device-code"
        )));
    }
    let token = response
        .ResponseData()
        .map_err(broker_error)?
        .GetAt(0)
        .map_err(broker_error)?
        .Token()
        .map_err(broker_error)?;
    if token.is_empty() {
        return Err(Error::TokenAcquisition(
            "Windows returned an empty access token".into(),
        ));
    }
    String::try_from(token)
        .map(SecretString::from)
        .map_err(|_| Error::TokenAcquisition("Windows returned an invalid UTF-16 token".into()))
}
