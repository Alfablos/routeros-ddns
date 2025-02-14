use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::io::ErrorKind;
use std::marker::PhantomData;

use crate::cloudflare::auth;
use crate::validators;

use auth::{CloudflareAuth, NoZones, WithZones, Zone};
use reqwest::{Client, IntoUrl, Method, Response, StatusCode};
use reqwest::header::HeaderMap;
use serde::Serialize;


const CLOUDFLARE_API_BASE: &str = "";


use crate::cloudflare::api::{
    CFResponse,
};

pub struct CloudFlareClient<Z: Zone> {
    inner: reqwest::Client,
    auth: CloudflareAuth<Z>,
    phantom_data: PhantomData<Z>
}

impl CloudFlareClient<NoZones>
{
    pub fn new(auth: CloudflareAuth<NoZones>) -> Self {
        Self {
            auth,
            inner: reqwest::Client::new(),
            phantom_data: Default::default()
        }
    }

    pub async fn consolidate(&mut self) {
        self.auth.build_zones(&self.inner).await.unwrap();
        todo!()
    } // -> CloudFlareClient<WithZones>

    pub fn with_client<Z: Zone>(auth: CloudflareAuth<NoZones>, client: reqwest::Client) -> Self {
        Self { auth, inner: client, phantom_data: Default::default() }
    }

    // pub async fn list_records() ->
}


impl<Z> CloudFlareClient<Z>
where Z: Zone
{
    async fn paginate(&self, client: &reqwest::Client, url: impl IntoUrl + Clone, mut params: &mut HashMap<String, String>) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let resp_str = self.get_with_params(client, url.clone(), params).await?;
        let resp = serde_json::from_str::<CFResponse>(&resp_str);
        if resp.is_err() {
            let e = resp.unwrap_err();
            eprintln!("Unable to desserializa CF reponse: {e}");
            return Err(Box::new(e));
        }
        let resp: CFResponse = resp.unwrap();
        let mut page: u32 = resp.result_info.page;
        let per_page: u32 = resp.result_info.per_page;
        let total_pages: u32 = resp.result_info.total_pages;

        let mut resps: Vec<String> = Vec::with_capacity(total_pages as usize);


        if resp.errors().len() > 0 {
            eprintln!("{:?}", resp.errors().join("\n"));
            return Err(Box::new(std::io::Error::new(ErrorKind::Unsupported, format!("{:?}", resp.errors()))))
        }

        resps.push(resp_str);

        if total_pages> 1 {
            while page <= total_pages {
                println!("Page: {page}");
                println!("Per page: {per_page}");
                println!("Total pages: {total_pages}");
                let _ = params.insert(String::from("page"), (page + 1).to_string());
                resps.push(self.get_with_params(client, url.clone(), params).await?);
                page += 1;
            }
        }

        Ok(resps)
    }

    async fn get_with_params(&self, client: &reqwest::Client, url: impl IntoUrl, params: &HashMap<String, String>) -> Result<String, Box<dyn std::error::Error>> {
        let url = reqwest::Url::parse_with_params(url.as_str(), params)?;
        Ok(self.call_to_string(client, url, Method::GET, None as Option<&()>).await?)
    }


    async fn call_to_string<T: serde::Serialize>(&self, client: &reqwest::Client, url: impl IntoUrl, method: Method, data: Option<&T>) -> reqwest::Result<String> {
        self.call(client, url, method, HeaderMap::new(), data)
            .await?
            .text()
            .await
    }

    async fn call<T: serde::Serialize>(&self, client: &reqwest::Client, url: impl IntoUrl, method: Method, headers: HeaderMap, data: Option<&T>) -> reqwest::Result<Response>
    where
        T: Serialize
    {
        let mut request = client.request(method, url.into_url()?)
        .headers(headers);
        
        if let Some(d) = data {
            request = request.json(d);
        }
        
        request.send().await
    }
}

#[derive(Debug)]
pub enum CFClientError {
    RequestError {
        status_code: Option<StatusCode>,
        url: Option<reqwest::Url>
    },
    ParseError(validators::Error)
}

impl Display for CFClientError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            CFClientError::RequestError { status_code, url } => {
                write!(f, "Request error: ")?;
                let status_code = if let Some(status) = status_code {
                    status.as_str()
                } else {
                    "Unknown"
                };

                let url = if let Some(url) = url {
                    url.as_str()
                } else {
                    "Unknown"
                };

                write!(f, "status code: {}, ", status_code)?;
                write!(f, "url: {}", url)
            }
            CFClientError::ParseError(e) => write!(f, "{}", e.to_string())
        }
    }
}

impl std::error::Error for CFClientError {}

impl From<validators::Error> for CFClientError {
    fn from(value: validators::Error) -> Self {
        Self::ParseError(value)
    }
}
