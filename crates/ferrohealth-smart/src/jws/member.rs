// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The members of a JSON object read before a signature is checked, each by
//! its kind and, for a string, its text.
//!
//! A reader names the members it needs in a struct of [`Member`] fields,
//! read through [`Object`]. The JSON parser skips every other member, and
//! any member that is an array or an object, without building a
//! `serde_json::Value`. So an unverified segment costs a scan of its bytes
//! and never a tree of the caller's choosing.

use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::Deserializer;
use serde::de::IgnoredAny;
use serde::de::MapAccess;
use serde::de::SeqAccess;
use serde::de::Visitor;
use serde::de::value::MapAccessDeserializer;

/// One member of a JSON object, by its kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum Member {
    /// The object has no such member.
    #[default]
    Absent,
    /// The member is `null`.
    Null,
    /// The member is a string.
    Text(String),
    /// The member is a number, a boolean, an array or an object.
    Other,
}

impl Member {
    /// Returns whether the object has the member, whatever its value.
    pub(crate) const fn is_present(&self) -> bool {
        !matches!(self, Self::Absent)
    }

    /// Returns the text of a string member, `None` for an absent or `null`
    /// one, and `Err` for a member of another kind.
    pub(crate) fn nullable_text(self) -> Result<Option<String>, Self> {
        match self {
            Self::Absent | Self::Null => Ok(None),
            Self::Text(text) => Ok(Some(text)),
            Self::Other => Err(Self::Other),
        }
    }

    /// Returns the text of a string member, `None` for an absent one, and
    /// `Err` for `null` or a member of another kind.
    pub(crate) fn strict_text(self) -> Result<Option<String>, Self> {
        match self {
            Self::Absent => Ok(None),
            Self::Text(text) => Ok(Some(text)),
            other @ (Self::Null | Self::Other) => Err(other),
        }
    }
}

impl<'de> Deserialize<'de> for Member {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(MemberVisitor)
    }
}

/// The visitor of [`Member`].
struct MemberVisitor;

impl<'de> Visitor<'de> for MemberVisitor {
    type Value = Member;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Member, E> {
        Ok(Member::Text(value.to_owned()))
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Member, E> {
        Ok(Member::Text(value))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Member, E> {
        Ok(Member::Null)
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Member, E> {
        Ok(Member::Null)
    }

    fn visit_bool<E: serde::de::Error>(self, _value: bool) -> Result<Member, E> {
        Ok(Member::Other)
    }

    fn visit_i64<E: serde::de::Error>(self, _value: i64) -> Result<Member, E> {
        Ok(Member::Other)
    }

    fn visit_u64<E: serde::de::Error>(self, _value: u64) -> Result<Member, E> {
        Ok(Member::Other)
    }

    fn visit_f64<E: serde::de::Error>(self, _value: f64) -> Result<Member, E> {
        Ok(Member::Other)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Member, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Member::Other)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Member, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Member::Other)
    }
}

/// A member that should be a list of strings, by its kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum Texts {
    /// The object has no such member.
    #[default]
    Absent,
    /// The member is an array of strings.
    List(Vec<String>),
    /// The member is anything else, `null` included.
    Other,
}

impl<'de> Deserialize<'de> for Texts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(TextsVisitor)
    }
}

/// The visitor of [`Texts`].
struct TextsVisitor;

impl<'de> Visitor<'de> for TextsVisitor {
    type Value = Texts;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Texts, A::Error> {
        let mut texts = Some(Vec::new());
        while let Some(item) = seq.next_element::<Member>()? {
            match (item, texts.as_mut()) {
                (Member::Text(text), Some(list)) => list.push(text),
                _ => texts = None,
            }
        }
        Ok(texts.map_or(Texts::Other, Texts::List))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Texts, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Texts::Other)
    }

    fn visit_str<E: serde::de::Error>(self, _value: &str) -> Result<Texts, E> {
        Ok(Texts::Other)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Texts, E> {
        Ok(Texts::Other)
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Texts, E> {
        Ok(Texts::Other)
    }

    fn visit_bool<E: serde::de::Error>(self, _value: bool) -> Result<Texts, E> {
        Ok(Texts::Other)
    }

    fn visit_i64<E: serde::de::Error>(self, _value: i64) -> Result<Texts, E> {
        Ok(Texts::Other)
    }

    fn visit_u64<E: serde::de::Error>(self, _value: u64) -> Result<Texts, E> {
        Ok(Texts::Other)
    }

    fn visit_f64<E: serde::de::Error>(self, _value: f64) -> Result<Texts, E> {
        Ok(Texts::Other)
    }
}

/// A `T` read only from a JSON object; an array, which a derived struct
/// would read by position, is refused.
#[derive(Debug)]
pub(crate) struct Object<T>(pub(crate) T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

/// The visitor of [`Object`].
struct ObjectVisitor<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
    type Value = Object<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Object<T>, A::Error> {
        T::deserialize(MapAccessDeserializer::new(map)).map(Object)
    }
}

#[cfg(test)]
mod tests {
    use super::Member;
    use super::Object;
    use super::Texts;

    /// The members a test reads.
    #[derive(Debug, serde::Deserialize)]
    struct Read {
        #[serde(default)]
        a: Member,
        #[serde(default)]
        b: Member,
        #[serde(default)]
        c: Texts,
    }

    fn read(json: &str) -> Result<Read, serde_json::Error> {
        serde_json::from_str::<Object<Read>>(json).map(|object| object.0)
    }

    #[test]
    fn a_member_reads_as_its_kind() {
        let members = read(r#"{"a":"x","b":null,"c":["y","z"],"d":{"e":[1]}}"#).expect("reads");
        assert_eq!(Member::Text(String::from("x")), members.a);
        assert_eq!(Member::Null, members.b);
        assert_eq!(
            Texts::List(vec![String::from("y"), String::from("z")]),
            members.c
        );
        let members = read(r#"{"a":[{"b":1}],"b":7,"c":["y",1]}"#).expect("reads");
        assert_eq!(Member::Other, members.a);
        assert_eq!(Member::Other, members.b);
        assert_eq!(Texts::Other, members.c);
        assert_eq!(Member::Absent, read("{}").expect("reads").a);
    }

    #[test]
    fn an_array_or_a_repeated_member_does_not_read() {
        assert!(read(r#"["x","y"]"#).is_err(), "no struct by position");
        assert!(read(r#"{"a":"x","a":"y"}"#).is_err(), "a repeated name");
    }

    #[test]
    fn a_skipped_member_nests_deeper_than_the_parser_recurses() {
        // serde_json skips an ignored value with its own stack of frames, so
        // a skipped member's depth costs heap and never call depth.
        let deep = format!(
            r#"{{"a":"x","z":{}1{}}}"#,
            "[".repeat(5000),
            "]".repeat(5000)
        );
        let members = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || read(&deep).map(|members| members.a))
            .expect("a thread starts")
            .join()
            .expect("the read does not overflow its stack");
        assert_eq!(Member::Text(String::from("x")), members.expect("reads"));
    }
}
