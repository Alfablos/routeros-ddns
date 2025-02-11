use std::fmt::{Display, Formatter};
use std::marker::PhantomData;
use config::Map;
use indexmap::IndexMap;
use reqwest::{Method, Url};
use reqwest::header::HeaderValue;


/* AUTH */

// pub trait CFAuth: Zone {}
// pub struct GlobalApiKey;
// impl CFAuth for GlobalApiKey {}
// impl Zone for GlobalApiKey {}
// pub struct APIToken;
// impl CFAuth for APIToken {}
// impl Zone for APIToken {}

pub trait Zone {}
pub struct WithZones {}
impl Zone for WithZones {}
pub struct NoZones {}
impl Zone for NoZones {}


/// Higher level
#[derive(Clone, Debug)]
pub enum CloudflareAuthType {
    GlobalApiKey,
    ApiToken,
}

#[derive(Debug, Clone)]
pub struct ZoneAuth {
    id: Option<String>,
    api_token: String
}

impl ZoneAuth {
    pub fn new(id: Option<String>, api_token: String) -> Self {
        Self { id, api_token }
    }
}


pub struct CloudflareAuth<Z: Zone> {
    auth_type: CloudflareAuthType,
    zone_mapping: IndexMap<String, ZoneAuth>,
    phantom_data_zone: PhantomData<Z>
}


impl<Z: Zone> CloudflareAuth<Z> {
    pub fn new(auth_type: CloudflareAuthType, zone_mapping: IndexMap<String, ZoneAuth>) -> CloudflareAuth<NoZones> {
        Self { auth_type, zone_mapping, phantom_data_zone: PhantomData::default() }
    }
}


// impl CloudflareAuth<APIToken, WithZones> {
//     pub fn for_zone(&self, zone: impl AsRef<str>) -> Result<(String, String), Error>  {
//         &self.map.get(zone.as_ref()).ok_or(Error::ZoneNotFound)?;
//         Ok(("", "").into())
//     }
// }

impl<Z> From<CloudflareAuth<Z>> for Map<String, String>
where
    Z: Zone
{
    fn from(value: CloudflareAuth<Z>) -> Self {
        value.zone_mapping.into_iter().map(|(k, v)| (k, v.api_token)).collect()
    }
}

impl CloudflareAuth<NoZones> {
    pub fn insert_zone_mapping(&mut self, zone_name: impl AsRef<str>, api_token: impl AsRef<str>) -> Result<(), Error> {
        if self.zone_mapping.get(zone_name.as_ref()).is_some() {
            return Err(Error::DuplicatedZone);
        }

        self.zone_mapping.insert(zone_name.as_ref().to_string(), ZoneAuth {
            id: None,
            api_token: api_token.as_ref().to_string()
        });

        Ok(())
    }

    pub async fn build_zones(&mut self, http_client: &reqwest::Client) -> Result<(), String> {

        let mut request = reqwest::Request::new(Method::GET, Url::parse("https://api.cloudflare.com/client/v4/zones").unwrap());
        let mut headers = reqwest::header::HeaderMap::with_capacity(1);
        match self.auth_type {
            CloudflareAuthType::GlobalApiKey => {
                let auth = self.zone_mapping.get("global_api_key").unwrap();
                if auth.id.is_none() { panic!("Id is none?!") }
                headers.insert("X-Auth-Key", HeaderValue::from_str(&format!("{}", auth.api_token.clone())).unwrap());
                println!("{:#?}", &self.zone_mapping);
                println!("{:#?}", &headers);
                headers.insert("X-Auth-Email", HeaderValue::from_str(auth.id.as_ref().unwrap()).unwrap());
                request.headers_mut().extend(headers);
                let resp_str = http_client.execute(request).await.unwrap().text().await.unwrap();
                println!("{resp_str}")
            },
            CloudflareAuthType::ApiToken => {
                unimplemented!()
            }
        }

        for (zone, auth) in &self.zone_mapping {

        }

        Ok(())
    }
    // pub fn finalize
}


#[derive(Debug)]
pub enum Error {
    ZoneNotFound,
    DuplicatedZone
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::ZoneNotFound => write!(f, "No auth for zone found"),
            Error::DuplicatedZone => write!(f, "Zone already exists in mappings")
        }
    }
}

impl std::error::Error for Error {}

