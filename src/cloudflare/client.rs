use std::marker::PhantomData;
use crate::cloudflare::auth;

use auth::{CloudflareAuth, NoZones, WithZones, Zone};
use crate::http::HTTPClient;


pub struct CloudFlareClient<Z: Zone> {
    inner: HTTPClient,
    auth: CloudflareAuth<Z>,
    phantom_data: PhantomData<Z>
}

impl<> CloudFlareClient<NoZones>
{
    pub fn new(inner: HTTPClient, auth: CloudflareAuth<NoZones>) -> Self {
        Self {
            auth,
            inner,
            phantom_data: Default::default()
        }
    }

    pub async fn consolidate(mut self) -> CloudFlareClient<WithZones> {
        let auth_with_zones = self.auth.clone().build_zones(&self.inner).await.unwrap();
        CloudFlareClient {
            auth: auth_with_zones,
            inner: self.inner,
            phantom_data: Default::default()
        }
    }

    // pub async fn list_records() ->
}

