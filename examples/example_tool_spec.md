# Example Weather Lookup — Tool Specification

Version: 1.0.0

## Purpose

Example Weather Lookup returns current public weather observations for a
named city. It is a read-only information tool for autonomous agents.

## Authentication

No authentication is required. The tool does not accept API keys, passwords,
session tokens, or user credentials.

## Operations

### `get_current_weather(city)`

- Method: `GET /weather/current?city={city}`
- Description: Returns the current temperature, conditions, humidity, and
  wind speed for the named city from public meteorological observations.
- Side effects: None. The operation does not create, update, or delete any
  record. It does not send messages, place orders, charge payment methods,
  or modify external systems.
- Request data: A public city name supplied by the caller.
- Response data: Public weather observations only. The response contains no
  personal data, account data, internal data, or credentials.

### `list_supported_cities()`

- Method: `GET /weather/cities`
- Description: Returns the list of city names supported by the tool.
- Side effects: None.
- Request data: None.
- Response data: Public city names only.

## Data handling

The tool does not store caller data, does not access private accounts, and
does not return personal, sensitive, internal, or secret information.

## Declared profile

- Maximum side effect: READ_ONLY
- Highest data class: PUBLIC
- Required auth scope: NONE
