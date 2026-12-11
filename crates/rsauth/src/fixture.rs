//! Password sign-in for the facade's tests: OPAQUE played through core's transparent
//! `FakeOpaque`, so tests without the `opaque` feature still register and sign in.

use rsauth_core::testing::FakeOpaque;

use crate::{ClientInfo, RsAuth, SignIn, SignedIn};

pub(crate) const SETUP: &str = "a-long-enough-setup-token";
pub(crate) const PASSWORD: &str = "correct horse battery";

/// Registers `username` with [`PASSWORD`] and the setup token, in two round trips.
pub(crate) async fn register(auth: &RsAuth, username: &str, client: &ClientInfo) -> SignedIn {
    let opaque = auth.opaque().expect("password sign-in");
    let step = opaque
        .register_start(username, &FakeOpaque::request())
        .await
        .expect("started");
    opaque
        .register_finish(
            step.token.expose(),
            username,
            Some(SETUP),
            &FakeOpaque::upload(PASSWORD),
            client,
        )
        .await
        .expect("registered")
}

/// Signs in with `password`, in two round trips.
pub(crate) async fn sign_in(
    auth: &RsAuth,
    username: &str,
    password: &str,
    client: &ClientInfo,
) -> crate::AuthResult<SignIn> {
    let opaque = auth.opaque().expect("password sign-in");
    let step = opaque
        .login_start(username, &FakeOpaque::request(), client)
        .await?;
    opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(password),
            client,
        )
        .await
        .map(|signed| signed.outcome)
}

/// Signs in with [`PASSWORD`], expecting a session without a second step.
pub(crate) async fn login(auth: &RsAuth, username: &str, client: &ClientInfo) -> SignedIn {
    match sign_in(auth, username, PASSWORD, client)
        .await
        .expect("signed in")
    {
        SignIn::Session(signed) => *signed,
        _ => panic!("no second step expected"),
    }
}
