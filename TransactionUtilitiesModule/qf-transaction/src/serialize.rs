use crate::{
    constants::*,
    errors::{TransactionError, TransactionResult},
    types::*,
};
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerializationFormat {
    Borsh,
    Json,
    Binary,
    Compressed,
}

pub trait QuantumSerializable: Sized {
    fn serialize_quantum(&self, format: SerializationFormat) -> TransactionResult<Vec<u8>>;
    fn deserialize_quantum(data: &[u8], format: SerializationFormat) -> TransactionResult<Self>;
    fn serialize_to_string(&self, format: SerializationFormat) -> TransactionResult<String>;
    fn deserialize_from_string(data: &str, format: SerializationFormat) -> TransactionResult<Self>;
}

impl QuantumSerializable for QuantumTransaction {
    fn serialize_quantum(&self, format: SerializationFormat) -> TransactionResult<Vec<u8>> {
        match format {
            SerializationFormat::Borsh => {
                let mut data = Vec::new();
                data.push(format_ids::BORSH);
                data.push(self.version);
                data.extend(borsh::to_vec(self)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))?);
                Ok(data)
            }
            SerializationFormat::Json => {
                let mut data = Vec::new();
                data.push(format_ids::JSON);
                data.push(self.version);
                data.extend(serde_json::to_vec(self)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))?);
                Ok(data)
            }
            SerializationFormat::Binary => {
                let mut data = Vec::new();
                data.push(format_ids::BINARY);
                data.push(self.version);
                data.extend(bincode::serialize(self)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))?);
                Ok(data)
            }
            SerializationFormat::Compressed => {
                let borsh_data = self.serialize_quantum(SerializationFormat::Borsh)?;
                let mut data = Vec::new();
                data.push(format_ids::COMPRESSED);
                data.push(self.version);
                data.extend(compress_data(&borsh_data)?);
                Ok(data)
            }
        }
    }

    fn deserialize_quantum(data: &[u8], format: SerializationFormat) -> TransactionResult<Self> {
        if data.len() < 2 {
            return Err(TransactionError::serialization_error(
                "Invalid data format".to_string(),
            ));
        }

        let format_id = data[0];
        let version = data[1];
        let payload = &data[2..];

        if version > version_constants::MAX_SUPPORTED_VERSION {
            return Err(TransactionError::serialization_error(format!(
                "Unsupported version: {}",
                version
            )));
        }

        match format {
            SerializationFormat::Borsh => {
                if format_id != format_ids::BORSH {
                    return Err(TransactionError::serialization_error(
                        "Format ID mismatch for Borsh".to_string(),
                    ));
                }
                borsh::from_slice(payload)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Json => {
                if format_id != format_ids::JSON {
                    return Err(TransactionError::serialization_error(
                        "Format ID mismatch for JSON".to_string(),
                    ));
                }
                serde_json::from_slice(payload)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Binary => {
                if format_id != format_ids::BINARY {
                    return Err(TransactionError::serialization_error(
                        "Format ID mismatch for Binary".to_string(),
                    ));
                }
                bincode::deserialize(payload)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Compressed => {
                if format_id != format_ids::COMPRESSED {
                    return Err(TransactionError::serialization_error(
                        "Format ID mismatch for Compressed".to_string(),
                    ));
                }
                let decompressed = decompress_data(payload)?;
                Self::deserialize_quantum(&decompressed, SerializationFormat::Borsh)
            }
        }
    }

    fn serialize_to_string(&self, format: SerializationFormat) -> TransactionResult<String> {
        match format {
            SerializationFormat::Json => {
                serde_json::to_string_pretty(self)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            _ => {
                let data = self.serialize_quantum(format)?;
                Ok(base64::encode(data))
            }
        }
    }

    fn deserialize_from_string(data: &str, format: SerializationFormat) -> TransactionResult<Self> {
        match format {
            SerializationFormat::Json => {
                serde_json::from_str(data)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            _ => {
                let decoded = base64::decode(data)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))?;
                Self::deserialize_quantum(&decoded, format)
            }
        }
    }
}

impl QuantumSerializable for QuantumSignature {
    fn serialize_quantum(&self, format: SerializationFormat) -> TransactionResult<Vec<u8>> {
        match format {
            SerializationFormat::Borsh => {
                borsh::to_vec(self)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Json => {
                serde_json::to_vec(self)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Binary => {
                bincode::serialize(self)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Compressed => {
                let borsh_data = self.serialize_quantum(SerializationFormat::Borsh)?;
                compress_data(&borsh_data)
            }
        }
    }

    fn deserialize_quantum(data: &[u8], format: SerializationFormat) -> TransactionResult<Self> {
        match format {
            SerializationFormat::Borsh => {
                borsh::from_slice(data)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Json => {
                serde_json::from_slice(data)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Binary => {
                bincode::deserialize(data)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Compressed => {
                let decompressed = decompress_data(data)?;
                Self::deserialize_quantum(&decompressed, SerializationFormat::Borsh)
            }
        }
    }

    fn serialize_to_string(&self, format: SerializationFormat) -> TransactionResult<String> {
        match format {
            SerializationFormat::Json => {
                serde_json::to_string_pretty(self)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            _ => {
                let data = self.serialize_quantum(format)?;
                Ok(hex::encode(data))
            }
        }
    }

    fn deserialize_from_string(data: &str, format: SerializationFormat) -> TransactionResult<Self> {
        match format {
            SerializationFormat::Json => {
                serde_json::from_str(data)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            _ => {
                let decoded = hex::decode(data)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))?;
                Self::deserialize_quantum(&decoded, format)
            }
        }
    }
}

impl QuantumSerializable for MultiSigConfig {
    fn serialize_quantum(&self, format: SerializationFormat) -> TransactionResult<Vec<u8>> {
        match format {
            SerializationFormat::Borsh => {
                borsh::to_vec(self)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Json => {
                serde_json::to_vec(self)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Binary => {
                bincode::serialize(self)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Compressed => {
                let borsh_data = self.serialize_quantum(SerializationFormat::Borsh)?;
                compress_data(&borsh_data)
            }
        }
    }

    fn deserialize_quantum(data: &[u8], format: SerializationFormat) -> TransactionResult<Self> {
        match format {
            SerializationFormat::Borsh => {
                borsh::from_slice(data)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Json => {
                serde_json::from_slice(data)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Binary => {
                bincode::deserialize(data)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            SerializationFormat::Compressed => {
                let decompressed = decompress_data(data)?;
                Self::deserialize_quantum(&decompressed, SerializationFormat::Borsh)
            }
        }
    }

    fn serialize_to_string(&self, format: SerializationFormat) -> TransactionResult<String> {
        match format {
            SerializationFormat::Json => {
                serde_json::to_string_pretty(self)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            _ => {
                let data = self.serialize_quantum(format)?;
                Ok(base64::encode(data))
            }
        }
    }

    fn deserialize_from_string(data: &str, format: SerializationFormat) -> TransactionResult<Self> {
        match format {
            SerializationFormat::Json => {
                serde_json::from_str(data)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))
            }
            _ => {
                let decoded = base64::decode(data)
                    .map_err(|e| TransactionError::serialization_error(e.to_string()))?;
                Self::deserialize_quantum(&decoded, format)
            }
        }
    }
}

pub fn compress_data(data: &[u8]) -> TransactionResult<Vec<u8>> {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data)
        .map_err(|e| TransactionError::serialization_error(e.to_string()))?;
    
    encoder.finish()
        .map_err(|e| TransactionError::serialization_error(e.to_string()))
}

pub fn decompress_data(compressed_data: &[u8]) -> TransactionResult<Vec<u8>> {
    use flate2::read::GzDecoder;
    use std::io::Read;

    let mut decoder = GzDecoder::new(compressed_data);
    let mut decompressed = Vec::new();
    decoder.read_to_end(&mut decompressed)
        .map_err(|e| TransactionError::serialization_error(e.to_string()))?;
    
    Ok(decompressed)
}

pub fn estimate_serialized_size<T: QuantumSerializable>(
    item: &T,
    format: SerializationFormat,
) -> TransactionResult<usize> {
    let serialized = item.serialize_quantum(format)?;
    Ok(serialized.len())
}

pub fn validate_serialization_format(data: &[u8]) -> TransactionResult<SerializationFormat> {
    if data.is_empty() {
        return Err(TransactionError::serialization_error(
            "Empty data".to_string(),
        ));
    }

    match data[0] {
        format_ids::BORSH => Ok(SerializationFormat::Borsh),
        format_ids::JSON => Ok(SerializationFormat::Json),
        format_ids::BINARY => Ok(SerializationFormat::Binary),
        format_ids::COMPRESSED => Ok(SerializationFormat::Compressed),
        _ => Err(TransactionError::serialization_error(
            "Unknown format ID".to_string(),
        )),
    }
}

pub fn create_serialization_header(format: SerializationFormat, version: u8) -> Vec<u8> {
    let format_id = match format {
        SerializationFormat::Borsh => format_ids::BORSH,
        SerializationFormat::Json => format_ids::JSON,
        SerializationFormat::Binary => format_ids::BINARY,
        SerializationFormat::Compressed => format_ids::COMPRESSED,
    };
    
    vec![format_id, version]
}

pub fn parse_serialization_header(data: &[u8]) -> TransactionResult<(SerializationFormat, u8)> {
    if data.len() < 2 {
        return Err(TransactionError::serialization_error(
            "Invalid header length".to_string(),
        ));
    }

    let format = validate_serialization_format(&[data[0]])?;
    let version = data[1];

    if version > version_constants::MAX_SUPPORTED_VERSION {
        return Err(TransactionError::serialization_error(format!(
            "Unsupported version: {}",
            version
        )));
    }

    Ok((format, version))
}

pub struct SerializationStats {
    pub original_size: usize,
    pub serialized_size: usize,
    pub compression_ratio: f64,
    pub format: SerializationFormat,
}

pub fn analyze_serialization<T: QuantumSerializable>(
    item: &T,
    formats: &[SerializationFormat],
) -> TransactionResult<Vec<SerializationStats>> {
    let mut stats = Vec::new();
    let original_size = std::mem::size_of_val(item);

    for &format in formats {
        let serialized = item.serialize_quantum(format)?;
        let serialized_size = serialized.len();
        let compression_ratio = if original_size > 0 {
            serialized_size as f64 / original_size as f64
        } else {
            1.0
        };

        stats.push(SerializationStats {
            original_size,
            serialized_size,
            compression_ratio,
            format,
        });
    }

    Ok(stats)
}

pub fn batch_serialize<T: QuantumSerializable>(
    items: &[T],
    format: SerializationFormat,
) -> TransactionResult<Vec<u8>> {
    let mut result = Vec::new();
    
    result.extend_from_slice(&(items.len() as u32).to_le_bytes());
    
    for item in items {
        let serialized = item.serialize_quantum(format)?;
        result.extend_from_slice(&(serialized.len() as u32).to_le_bytes());
        result.extend_from_slice(&serialized);
    }

    Ok(result)
}

pub fn batch_deserialize<T: QuantumSerializable>(
    data: &[u8],
    format: SerializationFormat,
) -> TransactionResult<Vec<T>> {
    if data.len() < 4 {
        return Err(TransactionError::serialization_error(
            "Invalid batch data".to_string(),
        ));
    }

    let count = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let mut items = Vec::with_capacity(count);
    let mut offset = 4;

    for _ in 0..count {
        if offset + 4 > data.len() {
            return Err(TransactionError::serialization_error(
                "Incomplete batch data".to_string(),
            ));
        }

        let item_size = u32::from_le_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]) as usize;
        offset += 4;

        if offset + item_size > data.len() {
            return Err(TransactionError::serialization_error(
                "Incomplete item data".to_string(),
            ));
        }

        let item_data = &data[offset..offset + item_size];
        let item = T::deserialize_quantum(item_data, format)?;
        items.push(item);
        offset += item_size;
    }

    Ok(items)
}

pub fn secure_serialize<T: QuantumSerializable>(
    item: &T,
    format: SerializationFormat,
    encryption_key: Option<&[u8; 32]>,
) -> TransactionResult<Vec<u8>> {
    let mut serialized = item.serialize_quantum(format)?;

    if let Some(key) = encryption_key {
        serialized = encrypt_data(&serialized, key)?;
    }

    let checksum = calculate_checksum(&serialized);
    serialized.extend_from_slice(&checksum);

    Ok(serialized)
}

pub fn secure_deserialize<T: QuantumSerializable>(
    data: &[u8],
    format: SerializationFormat,
    encryption_key: Option<&[u8; 32]>,
) -> TransactionResult<T> {
    if data.len() < 32 {
        return Err(TransactionError::serialization_error(
            "Invalid secure data".to_string(),
        ));
    }

    let (payload, checksum) = data.split_at(data.len() - 32);
    let expected_checksum = calculate_checksum(payload);

    if checksum != expected_checksum {
        return Err(TransactionError::serialization_error(
            "Checksum verification failed".to_string(),
        ));
    }

    let mut decrypted_payload = payload.to_vec();
    if let Some(key) = encryption_key {
        decrypted_payload = decrypt_data(&decrypted_payload, key)?;
    }

    T::deserialize_quantum(&decrypted_payload, format)
}

fn encrypt_data(data: &[u8], key: &[u8; 32]) -> TransactionResult<Vec<u8>> {
    use sha2::{Digest, Sha256};
    
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(data);
    let hash = hasher.finalize();
    
    let mut encrypted = Vec::new();
    for (i, &byte) in data.iter().enumerate() {
        encrypted.push(byte ^ hash[i % 32]);
    }
    
    Ok(encrypted)
}

fn decrypt_data(encrypted_data: &[u8], key: &[u8; 32]) -> TransactionResult<Vec<u8>> {
    encrypt_data(encrypted_data, key)
}

fn calculate_checksum(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quantum_transaction_serialization() {
        let transaction = QuantumTransaction::new(
            solana_sdk::transaction::Transaction::default(),
            qf_hybrid::CryptoMode::Classical,
        );

        let formats = [
            SerializationFormat::Borsh,
            SerializationFormat::Json,
            SerializationFormat::Binary,
            SerializationFormat::Compressed,
        ];

        for format in formats {
            let serialized = transaction.serialize_quantum(format).unwrap();
            let deserialized = QuantumTransaction::deserialize_quantum(&serialized, format).unwrap();
            assert_eq!(transaction, deserialized);
        }
    }

    #[test]
    fn test_string_serialization() {
        let transaction = QuantumTransaction::new(
            solana_sdk::transaction::Transaction::default(),
            qf_hybrid::CryptoMode::Classical,
        );

        let json_string = transaction.serialize_to_string(SerializationFormat::Json).unwrap();
        let deserialized = QuantumTransaction::deserialize_from_string(&json_string, SerializationFormat::Json).unwrap();
        assert_eq!(transaction, deserialized);

        let base64_string = transaction.serialize_to_string(SerializationFormat::Borsh).unwrap();
        let deserialized = QuantumTransaction::deserialize_from_string(&base64_string, SerializationFormat::Borsh).unwrap();
        assert_eq!(transaction, deserialized);
    }

    #[test]
    fn test_compression() {
        let data = vec![0u8; 1000];
        let compressed = compress_data(&data).unwrap();
        let decompressed = decompress_data(&compressed).unwrap();
        
        assert_eq!(data, decompressed);
        assert!(compressed.len() < data.len());
    }

    #[test]
    fn test_serialization_header() {
        let header = create_serialization_header(SerializationFormat::Borsh, 1);
        assert_eq!(header.len(), 2);
        assert_eq!(header[0], format_ids::BORSH);
        assert_eq!(header[1], 1);

        let (format, version) = parse_serialization_header(&header).unwrap();
        assert_eq!(format, SerializationFormat::Borsh);
        assert_eq!(version, 1);
    }

    #[test]
    fn test_batch_serialization() {
        let transactions = vec![
            QuantumTransaction::new(
                solana_sdk::transaction::Transaction::default(),
                qf_hybrid::CryptoMode::Classical,
            ),
            QuantumTransaction::new(
                solana_sdk::transaction::Transaction::default(),
                qf_hybrid::CryptoMode::PostQuantum,
            ),
        ];

        let serialized = batch_serialize(&transactions, SerializationFormat::Borsh).unwrap();
        let deserialized: Vec<QuantumTransaction> = batch_deserialize(&serialized, SerializationFormat::Borsh).unwrap();
        
        assert_eq!(transactions.len(), deserialized.len());
        for (original, deserialized) in transactions.iter().zip(deserialized.iter()) {
            assert_eq!(original, deserialized);
        }
    }

    #[test]
    fn test_secure_serialization() {
        let transaction = QuantumTransaction::new(
            solana_sdk::transaction::Transaction::default(),
            qf_hybrid::CryptoMode::Classical,
        );
        
        let key = [42u8; 32];
        let secure_data = secure_serialize(&transaction, SerializationFormat::Borsh, Some(&key)).unwrap();
        let deserialized = secure_deserialize(&secure_data, SerializationFormat::Borsh, Some(&key)).unwrap();
        
        assert_eq!(transaction, deserialized);
    }

    #[test]
    fn test_serialization_stats() {
        let transaction = QuantumTransaction::new(
            solana_sdk::transaction::Transaction::default(),
            qf_hybrid::CryptoMode::Classical,
        );

        let formats = vec![
            SerializationFormat::Borsh,
            SerializationFormat::Json,
            SerializationFormat::Compressed,
        ];

        let stats = analyze_serialization(&transaction, &formats).unwrap();
        assert_eq!(stats.len(), 3);
        
        for stat in stats {
            assert!(stat.serialized_size > 0);
            assert!(stat.compression_ratio > 0.0);
        }
    }
}
