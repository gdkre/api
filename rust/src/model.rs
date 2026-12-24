use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryInfo {
    pub binary_id: String,
    pub name: String,
    pub format: String,
    pub language: String,
    pub sha256: String,
    #[serde(with = "crate::address")]
    pub image_base: u64,
    pub function_count: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Function {
    #[serde(with = "crate::address")]
    pub address: u64,
    pub name: String,
    pub size: u64,
    pub signature: String,
    pub external: bool,
    pub thunk: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FunctionPage {
    pub total: usize,
    pub offset: usize,
    pub functions: Vec<Function>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudBinary {
    pub image_base: String,
    pub bitness: u32,
    pub entry_point: Option<String>,
    pub sections: Vec<CloudSection>,
    pub functions: Vec<CloudFunction>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CloudSection {
    pub name: String,
    pub address: String,
    pub size: u64,
    pub execute: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CloudFunction {
    pub address: String,
    pub size: u64,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CloudDisassembly {
    pub address: String,
    pub total: usize,
    pub offset: usize,
    pub complete: bool,
    pub instructions: Vec<CloudInstruction>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CloudInstruction {
    pub address: String,
    pub bytes: Vec<u8>,
    pub text: String,
}
