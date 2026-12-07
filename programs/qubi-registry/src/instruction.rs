use solana_program_error::ProgramError;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Instruction {
    Initialize,
    RegisterVersion {
        version: u32,
        wire_spec_digest: [u8; 32],
        verifier_id: [u8; 32],
    },
    AppendCheckpoint {
        version: u32,
        record_id: [u8; 32],
        commitment: [u8; 32],
    },
}

impl Instruction {
    pub(crate) fn decode(data: &[u8]) -> Result<Self, ProgramError> {
        let (&tag, fields) = data
            .split_first()
            .ok_or(ProgramError::InvalidInstructionData)?;
        if tag == 0 && fields.is_empty() {
            return Ok(Self::Initialize);
        }
        let fields =
            <&[u8; 68]>::try_from(fields).map_err(|_| ProgramError::InvalidInstructionData)?;
        let (raw_version, rest) = fields.split_at(4);
        let (first, second) = rest.split_at(32);
        let version = u32::from_le_bytes(raw_version.try_into().unwrap());
        let first = <[u8; 32]>::try_from(first).unwrap();
        let second = <[u8; 32]>::try_from(second).unwrap();
        if version == 0 || first == [0; 32] || second == [0; 32] {
            return Err(ProgramError::InvalidInstructionData);
        }

        match tag {
            1 => Ok(Self::RegisterVersion {
                version,
                wire_spec_digest: first,
                verifier_id: second,
            }),
            2 => Ok(Self::AppendCheckpoint {
                version,
                record_id: first,
                commitment: second,
            }),
            _ => Err(ProgramError::InvalidInstructionData),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(tag: u8, version: u32, first: u8, second: u8) -> Vec<u8> {
        [
            vec![tag],
            version.to_le_bytes().into(),
            vec![first; 32],
            vec![second; 32],
        ]
        .concat()
    }

    #[test]
    fn parses_three_exact_instruction_encodings() {
        assert_eq!(Instruction::decode(&[0]), Ok(Instruction::Initialize));
        assert_eq!(
            Instruction::decode(&payload(1, 0x12345678, 9, 10)),
            Ok(Instruction::RegisterVersion {
                version: 0x12345678,
                wire_spec_digest: [9; 32],
                verifier_id: [10; 32]
            }),
        );
        assert_eq!(
            Instruction::decode(&payload(2, 3, 5, 6)),
            Ok(Instruction::AppendCheckpoint {
                version: 3,
                record_id: [5; 32],
                commitment: [6; 32]
            }),
        );
    }

    #[test]
    fn rejects_unknown_tags_noncanonical_lengths_and_zero_fields() {
        let baseline = payload(1, 1, 2, 3);
        for wrong in [
            vec![],
            vec![0, 0],
            baseline[..68].to_vec(),
            [baseline, vec![0]].concat(),
            payload(3, 1, 2, 3),
            payload(1, 0, 2, 3),
            payload(1, 1, 0, 3),
            payload(2, 1, 2, 0),
            payload(2, 0, 2, 3),
        ] {
            assert_eq!(
                Instruction::decode(&wrong),
                Err(ProgramError::InvalidInstructionData)
            );
        }
    }
}
