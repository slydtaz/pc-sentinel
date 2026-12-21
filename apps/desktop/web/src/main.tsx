import React from 'react';
import ReactDOM from 'react-dom/client';
import { Gallery } from './ui/Gallery';
import './design/theme.css';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <Gallery />
  </React.StrictMode>,
);
